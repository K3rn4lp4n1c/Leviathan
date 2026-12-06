"""Persist metadata-only PoC screening and resolve disagreements on the CLI.

Only source metadata and references are stored. PoC and module contents are
never downloaded. A batch is blocked as a whole while any item needs review or
has a source error; handoffs are published only after all blockers are gone.
"""

import json
import sqlite3
from collections.abc import Callable
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from goetia.marchosias import MetadataCatalog, SourceMetadataError
from goetia.vepar import Inventory
from mephisto import HANDOFF_SCHEMA_VERSION


def _handoff_payload(
    record_id: str,
    batch_id: str,
    revision: int,
    sha256: str,
    record_json: str | None,
) -> dict:
    """Build the Builder context from the stored CVE collection record."""
    record = {}
    if record_json:
        try:
            decoded = json.loads(record_json)
        except json.JSONDecodeError:
            decoded = {}
        if isinstance(decoded, dict):
            record = decoded
    cve = record.get("cve_list", {})
    containers = cve.get("containers", {}) if isinstance(cve, dict) else {}
    cna = containers.get("cna", {}) if isinstance(containers, dict) else {}
    if not isinstance(cna, dict):
        cna = {}
    metadata = cve.get("cveMetadata", {}) if isinstance(cve, dict) else {}
    if not isinstance(metadata, dict):
        metadata = {}
    references = cna.get("references", [])
    if not isinstance(references, list):
        references = []

    def reference_tags(reference: dict) -> list[str]:
        tags = reference.get("tags", [])
        if not isinstance(tags, list):
            return []
        return [tag for tag in tags if isinstance(tag, str)]

    advisories = [
        reference for reference in references
        if isinstance(reference, dict)
        and "advis" in " ".join(reference_tags(reference)).lower()
    ]
    fixes = [
        reference for reference in references
        if isinstance(reference, dict)
        and any(
            marker in " ".join(reference_tags(reference)).lower()
            for marker in ("fix", "patch", "remediation")
        )
    ]
    affected = cna.get("affected", [])
    if not isinstance(affected, list):
        affected = []
    platforms = sorted({
        platform
        for item in affected
        if isinstance(item, dict)
        for platform in item.get("platforms", [])
        if isinstance(platform, str)
    })
    return {
        "record_id": record_id,
        "batch_id": batch_id,
        "revision": revision,
        "source_sha256": sha256,
        "cve": {
            "id": metadata.get("cveId", record_id),
            "state": metadata.get("state"),
            "date_published": metadata.get("datePublished"),
            "date_updated": metadata.get("dateUpdated"),
        },
        "affected": affected,
        "platforms": platforms,
        "descriptions": cna.get("descriptions", []),
        "problem_types": cna.get("problemTypes", []),
        "references": references,
        "advisories": advisories,
        "fix_references": fixes,
        "nvd": record.get("nvd", {}),
    }


def _publish_handoffs(connection: sqlite3.Connection, batch_id: str) -> None:
    """Publish prepared records without overwriting earlier lineage."""
    blocked = connection.execute(
        "SELECT 1 FROM screening_results WHERE batch_id = ? "
        "AND decision IN ('pending', 'error') LIMIT 1",
        (batch_id,),
    ).fetchone()
    if blocked:
        return
    rows = connection.execute(
        "SELECT s.record_id, s.revision, r.sha256, r.record_json "
        "FROM screening_results AS s "
        "JOIN source_records AS r ON r.record_id = s.record_id "
        "AND r.revision = s.revision "
        "WHERE s.batch_id = ? AND s.decision = 'prepared'",
        (batch_id,),
    ).fetchall()
    for record_id, revision, sha256, record_json in rows:
        handoff_id = f"handoff:{batch_id}:{record_id}:{revision}:{sha256}"
        payload = {
            "schema_version": HANDOFF_SCHEMA_VERSION,
            "handoff_id": handoff_id,
            **_handoff_payload(record_id, batch_id, revision, sha256, record_json),
        }
        connection.execute(
            "INSERT INTO handoffs "
            "(handoff_id, record_id, revision, source_sha256, payload) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(handoff_id) DO NOTHING",
            (handoff_id, record_id, revision, sha256, json.dumps(payload)),
        )


def _store_source_record(
    connection: sqlite3.Connection, record: dict
) -> tuple[int, str]:
    """Store a CVE observation at a stable revision keyed by its content hash."""
    record_id = record["record_id"]
    source_hash = record["cve_list_sha256"]
    serialized = json.dumps(record, sort_keys=True)
    existing = connection.execute(
        "SELECT revision, record_json FROM source_records "
        "WHERE record_id = ? AND sha256 = ?",
        (record_id, source_hash),
    ).fetchone()
    if existing:
        if existing[1] is None:
            connection.execute(
                "UPDATE source_records SET record_json = ? "
                "WHERE record_id = ? AND revision = ?",
                (serialized, record_id, existing[0]),
            )
        return existing[0], source_hash
    revision = connection.execute(
        "SELECT COALESCE(MAX(revision), 0) + 1 FROM source_records "
        "WHERE record_id = ?",
        (record_id,),
    ).fetchone()[0]
    connection.execute(
        "INSERT INTO source_records (record_id, revision, sha256, record_json) "
        "VALUES (?, ?, ?, ?)",
        (record_id, revision, source_hash, serialized),
    )
    return revision, source_hash


def screen_inventory(
    inventory: Inventory,
    database: Path,
    *,
    exploitdb: Callable[[str], dict] | None = None,
    metasploit: Callable[[str], dict] | None = None,
) -> dict[str, int]:
    """Screen CVEs and persist outcomes and durable source failures.

    Completed decisions are not overwritten on a later run. Error rows retry
    using the same screening ID, while each failed source check is retained in
    ``screening_errors``. No handoff is written while a batch is blocked.
    """
    header, records, _ = inventory
    catalog = MetadataCatalog() if exploitdb is None or metasploit is None else None
    exploitdb = exploitdb or catalog.exploitdb
    metasploit = metasploit or catalog.metasploit
    counts = {"rejected": 0, "prepared": 0, "pending": 0, "errors": 0}
    batch_id = header["batch_id"]
    checked_at = datetime.now(UTC).isoformat()
    with closing(sqlite3.connect(database)) as connection:
        with connection:
            connection.execute("PRAGMA foreign_keys = ON")
            for record in records:
                if record.get("type") != "cve" or record.get("inventory_status") != "in_window":
                    continue
                cve_id = record["record_id"]
                existing = connection.execute(
                    "SELECT screening_id, decision FROM screening_results "
                    "WHERE batch_id = ? AND record_id = ?", (batch_id, cve_id)
                ).fetchone()
                if existing and existing[1] != "error":
                    continue
                screening_id = existing[0] if existing else str(uuid4())
                revision, _ = _store_source_record(connection, record)
                errors: list[tuple[str, str]] = []
                try:
                    edb = exploitdb(cve_id)
                except SourceMetadataError as error:
                    errors.append(("exploitdb", str(error)))
                    edb = {"source": "exploitdb", "status": "error", "error": str(error)}
                try:
                    msf = metasploit(cve_id)
                except SourceMetadataError as error:
                    errors.append(("metasploit", str(error)))
                    msf = {"source": "metasploit", "status": "error", "error": str(error)}
                decision = "error" if errors else (
                    "rejected" if edb["verified"] and msf["verified"] else
                    "prepared" if not edb["verified"] and not msf["verified"] else
                    "pending"
                )
                if existing:
                    connection.execute(
                        "UPDATE screening_results SET revision = ?, checked_at = ?, "
                        "exploitdb_json = ?, metasploit_json = ?, decision = ? "
                        "WHERE screening_id = ?",
                        (revision, checked_at, json.dumps(edb), json.dumps(msf), decision, screening_id),
                    )
                else:
                    connection.execute(
                        "INSERT INTO screening_results "
                        "(screening_id, batch_id, record_id, revision, checked_at, exploitdb_json, "
                        "metasploit_json, decision) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (screening_id, batch_id, cve_id, revision, checked_at, json.dumps(edb),
                         json.dumps(msf), decision),
                    )
                for source, message in errors:
                    connection.execute(
                        "INSERT INTO screening_errors "
                        "(error_id, screening_id, source, error, checked_at) VALUES (?, ?, ?, ?, ?)",
                        (str(uuid4()), screening_id, source, message, checked_at),
                    )
                counts["errors" if decision == "error" else decision] += 1
            counts["pending"] = connection.execute(
                "SELECT count(*) FROM screening_results "
                "WHERE batch_id = ? AND decision = 'pending'", (batch_id,)
            ).fetchone()[0]
            counts["errors"] = connection.execute(
                "SELECT count(*) FROM screening_results "
                "WHERE batch_id = ? AND decision = 'error'", (batch_id,)
            ).fetchone()[0]
            _publish_handoffs(connection, batch_id)
    return counts


def review_pending(
    database: Path,
    *,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> dict[str, int]:
    """Resolve pending disagreements and publish only fully cleared batches."""
    counts = {"rejected": 0, "prepared": 0, "skipped": 0}
    with closing(sqlite3.connect(database)) as connection:
        with connection:
            connection.execute("PRAGMA foreign_keys = ON")
            pending = connection.execute(
                "SELECT screening_id, record_id, exploitdb_json, metasploit_json "
                "FROM screening_results WHERE decision = 'pending' ORDER BY record_id"
            ).fetchall()
            for screening_id, record_id, edb_json, msf_json in pending:
                output_fn(f"Review {record_id}")
                output_fn(f"Exploit-DB metadata: {edb_json}")
                output_fn(f"Metasploit metadata: {msf_json}")
                while True:
                    verdict = input_fn("Verdict [reject / prepare / skip]: ").strip().lower()
                    if verdict in {"reject", "prepare", "skip"}:
                        break
                reviewer = input_fn("Reviewer ID: ").strip()
                while not reviewer:
                    output_fn("Reviewer ID cannot be blank.")
                    reviewer = input_fn("Reviewer ID: ").strip()
                rationale = input_fn("Rationale: ").strip()
                while not rationale:
                    output_fn("Rationale cannot be blank.")
                    rationale = input_fn("Rationale: ").strip()
                now = datetime.now(UTC).isoformat()
                connection.execute(
                    "INSERT INTO review_events VALUES (?, ?, ?, ?, ?, ?)",
                    (str(uuid4()), screening_id, reviewer, verdict, rationale, now),
                )
                decision = "rejected" if verdict == "reject" else "prepared" if verdict == "prepare" else "skipped"
                connection.execute(
                    "UPDATE screening_results SET decision = ? WHERE screening_id = ?",
                    (decision, screening_id),
                )
                counts[decision] += 1
                connection.commit()
            batches = connection.execute(
                "SELECT DISTINCT batch_id FROM screening_results"
            ).fetchall()
            for (batch_id,) in batches:
                _publish_handoffs(connection, batch_id)
            errors = connection.execute(
                "SELECT count(*) FROM screening_results WHERE decision = 'error'"
            ).fetchone()[0]
            pending_count = connection.execute(
                "SELECT count(*) FROM screening_results WHERE decision = 'pending'"
            ).fetchone()[0]
            if errors:
                counts["errors"] = errors
            if pending_count:
                counts["pending"] = pending_count
    return counts
