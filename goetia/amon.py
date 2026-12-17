"""Persist metadata-only PoC screening and resolve pending items on the CLI.

Decisions follow the rules in ``goetia.orobas``: any strong signal rejects,
any weak signal needs a person, and only a clean result from every source
prepares a CVE. Only source metadata and references are stored. PoC and
module contents are never downloaded. A batch is blocked as a whole while any
item is pending, failed, or incomplete; handoffs are published only after all
blockers are gone.

``rescreen`` applies the current rules to records already screened. When a
record whose handoff is already published moves off ``prepared``, the
handoff is tombstoned (rejected) or held (pending, error, or incomplete);
a later ``prepared`` decision releases the hold. Every check and decision is
appended to ``screening_checks`` and ``screening_decisions``.

Before a prepared record's handoff is published, ``goetia.eligos`` records
its disclosure-age selection decision; a CVE outside the window is not
published unless a person records an override.
"""

import json
import sqlite3
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from goetia import eligos
from goetia.orobas import (
    RULES_VERSION,
    Check,
    CheckFn,
    Sources,
    decide,
    github_token,
    legacy_check,
)
from goetia.vepar import Inventory
from mephisto import HANDOFF_SCHEMA_VERSION

# In-window batch records, and single CVEs requested by name (goetia.vassago).
SCREENED = frozenset({"in_window", "requested"})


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


def _publish_handoffs(
    connection: sqlite3.Connection, batch_id: str,
    overrides: dict[str, tuple[str, str]] | None = None,
) -> None:
    """Publish prepared, selected records without overwriting earlier lineage.

    Each new handoff first gets a disclosure-age selection decision
    (``goetia.eligos``); one outside the window is published only with an
    override in ``overrides`` (record ID to person and reason).
    """
    blocked = connection.execute(
        "SELECT 1 FROM screening_results WHERE batch_id = ? "
        "AND decision IN ('pending', 'error', 'incomplete') LIMIT 1",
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
        if connection.execute("SELECT 1 FROM handoffs WHERE handoff_id = ?",
                              (handoff_id,)).fetchone():
            continue
        selection = eligos.decide(connection, handoff_id, record_id, payload,
                                  override=(overrides or {}).get(record_id))
        if not selection.get("eligible"):
            continue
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


Decision = tuple[str, list[str], list[Check]]
SCREENABLE_AGAIN = ("error", "incomplete")
WORKERS = 8


def _check_functions(
    checks: dict[str, CheckFn] | None,
    sources: Sources | None,
    exploitdb: Callable[[str], dict] | None,
    metasploit: Callable[[str], dict] | None,
) -> tuple[dict[str, CheckFn], Callable[[list[str]], None]]:
    """Return the checks to run and a hook that prefetches shared lookups."""
    prepare: Callable[[list[str]], None] = lambda _ids: None  # noqa: E731
    if checks is None:
        sources = sources or Sources(github_token=github_token())
        checks = sources.checks()
        prepare = sources.prepare
    checks = dict(checks)
    if exploitdb is not None:
        checks["exploitdb"] = legacy_check("exploitdb", exploitdb)
    if metasploit is not None:
        checks["metasploit"] = legacy_check("metasploit", metasploit)
    return checks, prepare


def _evaluate(items: list[tuple[str, dict]], checks: dict[str, CheckFn]) -> list[Decision]:
    """Run every check for every CVE, in parallel across CVEs."""
    def one(item: tuple[str, dict]) -> Decision:
        results = [function(item[0], item[1]) for function in checks.values()]
        decision, reasons = decide(results)
        return decision, reasons, results
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        return list(pool.map(one, items))


def _record_screening(
    connection: sqlite3.Connection,
    screening_id: str,
    run_id: str,
    previous: str | None,
    result: Decision,
    decided_by: str,
) -> None:
    """Append one run's checks and decision, and set the current decision."""
    decision, reasons, results = result
    for check in results:
        connection.execute(
            "INSERT INTO screening_checks (check_id, screening_id, run_id, source, query, "
            "checked_at, index_version, index_sha256, status, signal, findings_json, error) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (str(uuid4()), screening_id, run_id, check.source, check.query, check.checked_at,
             check.index_version, check.index_sha256, check.status, check.signal,
             json.dumps(check.findings, sort_keys=True), check.error),
        )
        if check.status == "error" and check.source in ("exploitdb", "metasploit"):
            connection.execute(
                "INSERT INTO screening_errors (error_id, screening_id, source, error, "
                "checked_at) VALUES (?, ?, ?, ?, ?)",
                (str(uuid4()), screening_id, check.source, check.error or "failed",
                 check.checked_at),
            )
    connection.execute(
        "INSERT INTO screening_decisions (decision_id, screening_id, run_id, rules_version, "
        "previous, decision, reasons_json, decided_by, decided_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (str(uuid4()), screening_id, run_id, RULES_VERSION, previous, decision,
         json.dumps(reasons), decided_by, datetime.now(UTC).isoformat()),
    )


def _legacy_json(results: list[Check], source: str) -> str:
    for check in results:
        if check.source == source:
            return json.dumps({"source": source, "verified": check.signal == "strong",
                               "status": check.status, "signal": check.signal,
                               "matches": check.findings, "error": check.error})
    return json.dumps({"source": source, "status": "not_checked"})


def screen_inventory(
    inventory: Inventory,
    database: Path,
    *,
    exploitdb: Callable[[str], dict] | None = None,
    metasploit: Callable[[str], dict] | None = None,
    checks: dict[str, CheckFn] | None = None,
    sources: Sources | None = None,
    overrides: dict[str, tuple[str, str]] | None = None,
) -> dict[str, int]:
    """Screen CVEs under the current rules and persist every check.

    Completed decisions are not overwritten on a later run; ``error`` and
    ``incomplete`` rows are screened again under the same screening ID.
    Each source failure from Exploit-DB or Metasploit is also kept in
    ``screening_errors``. No handoff is written while a batch is blocked.
    """
    header, records, _ = inventory
    functions, prepare = _check_functions(checks, sources, exploitdb, metasploit)
    counts = {"rejected": 0, "prepared": 0, "pending": 0, "errors": 0, "incomplete": 0}
    batch_id = header["batch_id"]
    run_id = f"screen-{uuid4().hex}"
    checked_at = datetime.now(UTC).isoformat()
    with closing(sqlite3.connect(database)) as connection:
        connection.execute("PRAGMA foreign_keys = ON")
        todo = []
        for record in records:
            if record.get("type") != "cve" or record.get("inventory_status") not in SCREENED:
                continue
            existing = connection.execute(
                "SELECT screening_id, decision FROM screening_results "
                "WHERE batch_id = ? AND record_id = ?", (batch_id, record["record_id"])
            ).fetchone()
            if existing and existing[1] not in SCREENABLE_AGAIN:
                continue
            todo.append((record, existing))
        prepare([record["record_id"] for record, _ in todo])
        results = _evaluate([(record["record_id"], record) for record, _ in todo], functions)
        with connection:
            for (record, existing), result in zip(todo, results):
                screening_id = existing[0] if existing else str(uuid4())
                revision, _ = _store_source_record(connection, record)
                decision, _, checks_run = result
                values = (revision, checked_at, _legacy_json(checks_run, "exploitdb"),
                          _legacy_json(checks_run, "metasploit"), decision)
                if existing:
                    connection.execute(
                        "UPDATE screening_results SET revision = ?, checked_at = ?, "
                        "exploitdb_json = ?, metasploit_json = ?, decision = ? "
                        "WHERE screening_id = ?", (*values, screening_id))
                else:
                    connection.execute(
                        "INSERT INTO screening_results (screening_id, batch_id, record_id, "
                        "revision, checked_at, exploitdb_json, metasploit_json, decision) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (screening_id, batch_id, record["record_id"], *values))
                _record_screening(connection, screening_id, run_id,
                                  existing[1] if existing else None, result, "goetia")
                counts["errors" if decision == "error" else decision] += 1
            for name, decision in (("pending", "pending"), ("errors", "error"),
                                   ("incomplete", "incomplete")):
                counts[name] = connection.execute(
                    "SELECT count(*) FROM screening_results WHERE batch_id = ? AND decision = ?",
                    (batch_id, decision)).fetchone()[0]
            _publish_handoffs(connection, batch_id, overrides)
    return counts


def _handoffs_of(connection: sqlite3.Connection, batch_id: str, record_id: str) -> list[str]:
    return [row[0] for row in connection.execute(
        "SELECT handoff_id FROM handoffs WHERE handoff_id LIKE ? || '%'",
        (f"handoff:{batch_id}:{record_id}:",))]


def apply_to_handoffs(
    connection: sqlite3.Connection, batch_id: str, record_id: str, decision: str,
    reasons: list[str], actor: str,
) -> dict[str, int]:
    """Withdraw, hold, or release a record's published handoffs after a decision."""
    now = datetime.now(UTC).isoformat()
    changed = {"tombstoned": 0, "held": 0, "released": 0}
    summary = "; ".join(reasons)[:500]
    for handoff_id in _handoffs_of(connection, batch_id, record_id):
        active = connection.execute(
            "SELECT hold_id FROM handoff_holds WHERE handoff_id = ? AND released_at IS NULL",
            (handoff_id,)).fetchall()
        if decision in ("rejected", "prepared"):
            for (hold_id,) in active:
                connection.execute(
                    "UPDATE handoff_holds SET released_by = ?, released_at = ?, "
                    "release_reason = ? WHERE hold_id = ?",
                    (actor, now, f"screening decision {decision}", hold_id))
                changed["released"] += 1
        if decision == "rejected":
            changed["tombstoned"] += connection.execute(
                "INSERT OR IGNORE INTO handoff_tombstones (handoff_id, reason, tombstoned_by, "
                "tombstoned_at) VALUES (?, ?, ?, ?)",
                (handoff_id, f"public exploit signal (screening rules v{RULES_VERSION}): "
                 f"{summary}", actor, now)).rowcount
        elif decision in ("pending", "error", "incomplete") and not active:
            connection.execute(
                "INSERT INTO handoff_holds (hold_id, handoff_id, reason, held_by, held_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (str(uuid4()), handoff_id, f"screening {decision}: {summary}", actor, now))
            changed["held"] += 1
    return changed


def rescreen(
    database: Path,
    *,
    checks: dict[str, CheckFn] | None = None,
    sources: Sources | None = None,
    dry_run: bool = False,
    include_reviewed: bool = False,
    actor: str = "goetia",
) -> dict:
    """Screen prepared, error, and incomplete records again under the current rules.

    Records a person already reviewed are skipped unless ``include_reviewed``.
    A dry run changes nothing and reports what would change.
    """
    functions, prepare = _check_functions(checks, sources, None, None)
    run_id = f"rescreen-{uuid4().hex}"
    with closing(sqlite3.connect(database)) as connection:
        connection.execute("PRAGMA foreign_keys = ON")
        before = Counter(dict(connection.execute(
            "SELECT decision, count(*) FROM screening_results GROUP BY decision").fetchall()))
        rows = connection.execute(
            "SELECT s.screening_id, s.batch_id, s.record_id, s.revision, s.decision, "
            "r.record_json, EXISTS (SELECT 1 FROM review_events AS e "
            "WHERE e.screening_id = s.screening_id) AS reviewed "
            "FROM screening_results AS s JOIN source_records AS r "
            "ON r.record_id = s.record_id AND r.revision = s.revision "
            "WHERE s.decision IN ('prepared', 'error', 'incomplete') ORDER BY s.record_id"
        ).fetchall()
        skipped_reviewed = sum(1 for row in rows if row[6] and not include_reviewed)
        rows = [row for row in rows if include_reviewed or not row[6]]
        items = [(row[2], json.loads(row[5]) if row[5] else {}) for row in rows]
        prepare([cve for cve, _ in items])
        results = _evaluate(items, functions)
        after = Counter(before)
        transitions: Counter = Counter()
        signals: dict[str, Counter] = {}
        listed: dict[str, list[str]] = {"rejected": [], "pending": []}
        projected = Counter(before)
        effects = Counter()
        for row, result in zip(rows, results):
            old, new = row[4], result[0]
            after[old] -= 1
            after[new] += 1
            transitions[f"{old} -> {new}"] += 1
            for check in result[2]:
                signals.setdefault(check.source, Counter())[
                    check.signal if check.status in ("found", "none") else check.status] += 1
            if new in listed:
                listed[new].append(row[2])
            ran = [c for c in result[2] if c.status != "not_checked"]
            projected[old] -= 1
            projected[decide(ran)[0]] += 1
        if not dry_run:
            with connection:
                for row, result in zip(rows, results):
                    connection.execute(
                        "UPDATE screening_results SET decision = ?, checked_at = ?, "
                        "exploitdb_json = ?, metasploit_json = ? WHERE screening_id = ?",
                        (result[0], datetime.now(UTC).isoformat(),
                         _legacy_json(result[2], "exploitdb"),
                         _legacy_json(result[2], "metasploit"), row[0]))
                    _record_screening(connection, row[0], run_id, row[4], result, actor)
                    effects.update(apply_to_handoffs(connection, row[1], row[2], result[0],
                                                     result[1], actor))
                for (batch_id,) in connection.execute(
                        "SELECT DISTINCT batch_id FROM screening_results").fetchall():
                    _publish_handoffs(connection, batch_id)
    return {
        "run_id": None if dry_run else run_id, "dry_run": dry_run,
        "rules_version": RULES_VERSION, "rescreened": len(rows),
        "skipped_reviewed": skipped_reviewed,
        "before": {k: v for k, v in sorted(before.items()) if v},
        "after": {k: v for k, v in sorted(after.items()) if v},
        "after_if_unchecked_sources_find_nothing": {
            k: v for k, v in sorted(projected.items()) if v},
        "transitions": dict(sorted(transitions.items())),
        "signals_by_source": {k: dict(sorted(v.items())) for k, v in sorted(signals.items())},
        "rejected": listed["rejected"], "pending": listed["pending"],
        "handoffs": dict(effects),
    }


def _describe_checks(connection: sqlite3.Connection, screening_id: str) -> list[str]:
    run = connection.execute(
        "SELECT run_id FROM screening_checks WHERE screening_id = ? "
        "ORDER BY checked_at DESC, rowid DESC LIMIT 1", (screening_id,)).fetchone()
    if run is None:
        return []
    lines = []
    for source, status, signal, findings in connection.execute(
            "SELECT source, status, signal, findings_json FROM screening_checks "
            "WHERE screening_id = ? AND run_id = ? ORDER BY rowid", (screening_id, run[0])):
        lines.append(f"  {source}: {status}, signal {signal}; findings {findings[:400]}")
    return lines


def review_pending(
    database: Path,
    *,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> dict[str, int]:
    """Resolve pending items and publish, release, or withdraw their handoffs."""
    counts = {"rejected": 0, "prepared": 0, "skipped": 0}
    with closing(sqlite3.connect(database)) as connection:
        with connection:
            connection.execute("PRAGMA foreign_keys = ON")
            pending = connection.execute(
                "SELECT screening_id, batch_id, record_id, exploitdb_json, metasploit_json "
                "FROM screening_results WHERE decision = 'pending' ORDER BY record_id"
            ).fetchall()
            for screening_id, batch_id, record_id, edb_json, msf_json in pending:
                output_fn(f"Review {record_id}")
                details = _describe_checks(connection, screening_id)
                if details:
                    output_fn("Signals by source:")
                    for line in details:
                        output_fn(line)
                else:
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
                connection.execute(
                    "INSERT INTO screening_decisions (decision_id, screening_id, run_id, "
                    "rules_version, previous, decision, reasons_json, decided_by, decided_at) "
                    "VALUES (?, ?, NULL, ?, 'pending', ?, ?, ?, ?)",
                    (str(uuid4()), screening_id, RULES_VERSION, decision,
                     json.dumps([f"human review: {rationale}"]), reviewer, now))
                if decision != "skipped":
                    apply_to_handoffs(connection, batch_id, record_id, decision,
                                      [f"human review: {rationale}"], reviewer)
                counts[decision] += 1
                connection.commit()
            batches = connection.execute(
                "SELECT DISTINCT batch_id FROM screening_results"
            ).fetchall()
            for (batch_id,) in batches:
                _publish_handoffs(connection, batch_id)
            for name, decision in (("errors", "error"), ("pending", "pending"),
                                   ("incomplete", "incomplete")):
                total = connection.execute(
                    "SELECT count(*) FROM screening_results WHERE decision = ?",
                    (decision,)).fetchone()[0]
                if total:
                    counts[name] = total
    return counts
