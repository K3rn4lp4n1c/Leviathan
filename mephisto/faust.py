"""Validate CVE handoffs against the versioned Collector-to-Builder contract.

Version 1 mirrors the payload Goetia publishes to the ``handoffs`` table:
the CVE identity and state, the exact source record revision and SHA-256,
affected product/version entries, platform context, descriptions, problem
types, advisory and fix references, and NVD enrichment. Unknown top-level
fields are rejected so that excluded material, such as raw PoC-screen
evidence, cannot travel through the contract unnoticed.

Rejections carry a ``kind`` of ``malformed``, ``unsupported``, ``withdrawn``,
or ``stale`` and a human-readable reason.
"""

import hashlib
import json
import re
import sqlite3
from dataclasses import dataclass, field
from typing import Any

HANDOFF_SCHEMA_VERSION = "1"
SUPPORTED_HANDOFF_VERSIONS = frozenset({HANDOFF_SCHEMA_VERSION})

CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
SHA256 = re.compile(r"[0-9a-f]{64}")

_REQUIRED_FIELDS: dict[str, type | tuple[type, ...]] = {
    "schema_version": str,
    "handoff_id": str,
    "record_id": str,
    "batch_id": str,
    "revision": int,
    "source_sha256": str,
    "cve": dict,
    "affected": list,
    "platforms": list,
    "descriptions": list,
    "problem_types": list,
    "references": list,
    "advisories": list,
    "fix_references": list,
    "nvd": dict,
}


class HandoffRejected(ValueError):
    """A handoff cannot be consumed; ``kind`` says why in one word."""

    def __init__(self, kind: str, reason: str) -> None:
        super().__init__(f"{kind}: {reason}")
        self.kind = kind
        self.reason = reason


@dataclass(frozen=True)
class Handoff:
    """A validated handoff. ``payload`` is the exact document received."""

    handoff_id: str
    cve_id: str
    batch_id: str
    revision: int
    source_sha256: str
    schema_version: str
    content_sha256: str
    payload: dict[str, Any] = field(repr=False)

    @property
    def products(self) -> list[dict[str, Any]]:
        """Return the affected product entries as received."""
        return list(self.payload["affected"])


def canonical_sha256(document: Any) -> str:
    """Hash a JSON document in a key-order-independent form."""
    encoded = json.dumps(document, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _malformed(reason: str) -> HandoffRejected:
    return HandoffRejected("malformed", reason)


def _check_reference_list(payload: dict[str, Any], name: str) -> None:
    for index, reference in enumerate(payload[name]):
        if not isinstance(reference, dict) or not isinstance(reference.get("url"), str):
            raise _malformed(f"{name}[{index}] must be an object with a string url")


def validate_handoff(payload: Any) -> Handoff:
    """Validate a decoded handoff document and return its typed view.

    This checks structure and CVE state only. Use ``check_currency`` with
    the shared database to detect superseded or tombstoned handoffs.
    """
    if not isinstance(payload, dict):
        raise _malformed("handoff must be a JSON object")
    version = payload.get("schema_version")
    if version is None:
        raise HandoffRejected("unsupported", "schema_version is missing")
    if version not in SUPPORTED_HANDOFF_VERSIONS:
        raise HandoffRejected(
            "unsupported",
            f"schema_version {version!r} is not one of {sorted(SUPPORTED_HANDOFF_VERSIONS)}",
        )
    unknown = sorted(set(payload) - set(_REQUIRED_FIELDS))
    if unknown:
        raise _malformed(f"unknown fields are not allowed: {', '.join(unknown)}")
    for name, expected in _REQUIRED_FIELDS.items():
        if name not in payload:
            raise _malformed(f"required field {name!r} is missing")
        value = payload[name]
        if isinstance(value, bool) or not isinstance(value, expected):
            raise _malformed(f"field {name!r} has the wrong type")
    if not payload["handoff_id"].strip() or not payload["batch_id"].strip():
        raise _malformed("handoff_id and batch_id must be non-empty")
    if not CVE_ID.fullmatch(payload["record_id"]):
        raise _malformed(f"record_id {payload['record_id']!r} is not a CVE ID")
    if payload["revision"] < 1:
        raise _malformed("revision must be a positive integer")
    if not SHA256.fullmatch(payload["source_sha256"]):
        raise _malformed("source_sha256 must be 64 lowercase hex characters")

    cve = payload["cve"]
    if cve.get("id") != payload["record_id"]:
        raise _malformed("cve.id does not match record_id")
    state = cve.get("state")
    if state == "REJECTED":
        raise HandoffRejected("withdrawn", f"{payload['record_id']} is REJECTED in the CVE List")
    if state != "PUBLISHED":
        raise _malformed(f"cve.state must be PUBLISHED, not {state!r}")

    affected = payload["affected"]
    if not affected:
        raise _malformed("affected must name at least one product")
    for index, entry in enumerate(affected):
        if not isinstance(entry, dict):
            raise _malformed(f"affected[{index}] must be an object")
        if not any(isinstance(entry.get(key), str) for key in ("product", "packageName")):
            raise _malformed(f"affected[{index}] needs a product or packageName")
    if not all(isinstance(platform, str) for platform in payload["platforms"]):
        raise _malformed("platforms must be a list of strings")
    for name in ("references", "advisories", "fix_references"):
        _check_reference_list(payload, name)

    return Handoff(
        handoff_id=payload["handoff_id"],
        cve_id=payload["record_id"],
        batch_id=payload["batch_id"],
        revision=payload["revision"],
        source_sha256=payload["source_sha256"],
        schema_version=version,
        content_sha256=canonical_sha256(payload),
        payload=payload,
    )


def check_currency(handoff: Handoff, connection: sqlite3.Connection) -> None:
    """Reject a handoff that is tombstoned or built from a superseded record.

    The connection must use the shared Leviathan schema, which provides
    ``source_records`` and ``handoff_tombstones``.
    """
    tombstone = connection.execute(
        "SELECT reason FROM handoff_tombstones WHERE handoff_id = ?",
        (handoff.handoff_id,),
    ).fetchone()
    if tombstone:
        raise HandoffRejected("withdrawn", f"handoff is tombstoned: {tombstone[0]}")
    source = connection.execute(
        "SELECT 1 FROM source_records WHERE record_id = ? AND revision = ? AND sha256 = ?",
        (handoff.cve_id, handoff.revision, handoff.source_sha256),
    ).fetchone()
    if not source:
        raise HandoffRejected(
            "stale",
            f"source record {handoff.cve_id} revision {handoff.revision} "
            "with this hash is not in the database",
        )
    latest = connection.execute(
        "SELECT MAX(revision) FROM source_records WHERE record_id = ?",
        (handoff.cve_id,),
    ).fetchone()[0]
    if latest > handoff.revision:
        raise HandoffRejected(
            "stale",
            f"source record {handoff.cve_id} was superseded by revision {latest}",
        )


def active_hold(connection: sqlite3.Connection, handoff_id: str) -> str | None:
    """Return the reason a handoff is held, or ``None`` if it may be built.

    A held handoff is still current, but its screening needs a person or a
    complete re-screen before the CVE may be built.
    """
    row = connection.execute(
        "SELECT reason FROM handoff_holds WHERE handoff_id = ? AND released_at IS NULL "
        "ORDER BY held_at DESC LIMIT 1", (handoff_id,)).fetchone()
    return row[0] if row else None


def screening_summary(
    connection: sqlite3.Connection, batch_id: str, record_id: str
) -> dict[str, Any] | None:
    """Return the latest screening decision and its source checks for a record.

    Each check gives its source, query, time, index version or hash, status,
    signal, and number of findings. Finding details stay with the Collector.
    """
    screening = connection.execute(
        "SELECT screening_id, decision, checked_at FROM screening_results "
        "WHERE batch_id = ? AND record_id = ?", (batch_id, record_id)).fetchone()
    if screening is None:
        return None
    decision = connection.execute(
        "SELECT run_id, rules_version, decision, decided_by, decided_at FROM screening_decisions "
        "WHERE screening_id = ? ORDER BY decided_at DESC, rowid DESC LIMIT 1",
        (screening[0],)).fetchone()
    summary: dict[str, Any] = {"screening_id": screening[0], "decision": screening[1],
                               "rules_version": decision[1] if decision else "1",
                               "decided_by": decision[3] if decision else None,
                               "decided_at": decision[4] if decision else screening[2],
                               "checks": []}
    run = connection.execute(
        "SELECT run_id FROM screening_checks WHERE screening_id = ? "
        "ORDER BY checked_at DESC, rowid DESC LIMIT 1", (screening[0],)).fetchone()
    if run:
        for row in connection.execute(
                "SELECT source, query, checked_at, index_version, index_sha256, status, signal, "
                "findings_json FROM screening_checks WHERE screening_id = ? AND run_id = ? "
                "ORDER BY rowid", (screening[0], run[0])):
            summary["checks"].append({
                "source": row[0], "query": row[1], "checked_at": row[2],
                "index_version": row[3], "index_sha256": row[4], "status": row[5],
                "signal": row[6], "findings": len(json.loads(row[7]))})
    return summary


def selection_decision(
    connection: sqlite3.Connection, handoff_id: str
) -> dict[str, Any] | None:
    """Return the Collector's newest disclosure-age selection decision for a handoff.

    The decision records the policy, the UTC selection date it was made on,
    the disclosure date, the result, and any recorded override. Consumers
    honor it as made; they do not re-assess eligibility against a later date.
    """
    row = connection.execute(
        "SELECT selection_id, policy_json, selection_date, disclosed_at, age_days, status, "
        "eligible, override_by, override_reason, decided_by, decided_at "
        "FROM selection_decisions WHERE handoff_id = ? "
        "ORDER BY decided_at DESC, rowid DESC LIMIT 1", (handoff_id,)).fetchone()
    if row is None:
        return None
    decision: dict[str, Any] = {
        "selection_id": row[0], "policy": json.loads(row[1]), "selection_date": row[2],
        "disclosed_at": row[3], "age_days": row[4], "status": row[5], "eligible": bool(row[6]),
        "decided_by": row[9], "decided_at": row[10]}
    if row[7]:
        decision["override"] = {"by": row[7], "reason": row[8], "at": row[10]}
    return decision
