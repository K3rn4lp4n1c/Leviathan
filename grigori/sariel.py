"""Persist Builder work states in the shared SQLite database.

Each build moves through an explicit transition table, and every move is
appended to ``build_events`` with its actor and reason. Only
``builds.state`` is updated in place; plans, target manifests, decisions,
and outputs are append-only, so resuming work never overwrites evidence.

Validated targets (``validated``) follow approval. Pending review (``ready_for_review``) and waiting states
(``awaiting_tools``, ``awaiting_decision``) are distinct from a failed
build (``build_failed``) and from an infeasible or rejected candidate
(``excluded``). Builds are independent rows, so one waiting build never
blocks another.
"""

import json
import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from mephisto import Handoff
from mephisto.faust import canonical_sha256

SCHEMA = Path(__file__).resolve().parent.parent / "scripts" / "schema.sql"

TRANSITIONS: dict[str, frozenset[str]] = {
    "received": frozenset({"assessing", "excluded"}),
    "assessing": frozenset({"awaiting_tools", "awaiting_decision", "planned", "excluded"}),
    "awaiting_tools": frozenset({"assessing", "excluded"}),
    "awaiting_decision": frozenset({"planned", "excluded"}),
    "planned": frozenset({"assessing", "building", "excluded"}),
    "building": frozenset({"ready_for_review", "build_failed"}),
    "build_failed": frozenset({"assessing", "excluded"}),
    # ready_for_review -> assessing: only when the builder's own consistency
    # check fails before any review (semjaza.reopen_after_consistency).
    "ready_for_review": frozenset({"approved", "changes_requested", "assessing", "excluded"}),
    "changes_requested": frozenset({"assessing", "excluded"}),
    "approved": frozenset({"validated", "excluded"}),
    "validated": frozenset({"excluded"}),
    "excluded": frozenset(),
}
WAITING_ON_HUMAN = frozenset({"awaiting_tools", "awaiting_decision", "ready_for_review"})
TERMINAL = frozenset({"excluded"})


class StateError(RuntimeError):
    """A requested action is not valid for the build's current state."""


def utc_now() -> str:
    """Return the current UTC time in ISO 8601 form."""
    return datetime.now(UTC).isoformat()


APPEND_ONLY = ("build_plans", "build_targets", "build_outputs", "build_decisions",
               "screening_decisions", "consistency_evidence", "selection_decisions",
               "fix_designations")
REBUILT = {"builds": ("'validated'",), "build_decisions": ("'validate'", "evidence_json")}
ADDED_COLUMNS = {"builder_sessions": {"model_source": "TEXT",
                                      "provider_models_json": "TEXT NOT NULL DEFAULT '[]'"}}


def _rebuild(connection: sqlite3.Connection, schema: str, table: str,
             required: tuple[str, ...]) -> None:
    """Rebuild one table from an older schema in place, keeping every row.

    Follows SQLite's documented procedure for changing a CHECK constraint:
    with foreign keys off, create the new table, copy the shared columns,
    drop the old table, and rename the new one, all in one transaction.
    Rows were checked against foreign keys when they were first inserted.
    """
    current = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
    ).fetchone()[0]
    if all(token in current for token in required):
        return
    definition = re.search(rf"CREATE TABLE IF NOT EXISTS {table} \(.*?\n\);", schema, re.DOTALL)
    if definition is None:
        raise RuntimeError(f"schema.sql has no {table} definition")
    old = [row[1] for row in connection.execute(f"PRAGMA table_info({table})")]
    new_definition = definition.group(0).replace(
        f"CREATE TABLE IF NOT EXISTS {table} (", f"CREATE TABLE {table}_new (", 1)
    shared = ", ".join(column for column in old
                       if re.search(rf"^\s+{re.escape(column)}\s", new_definition, re.MULTILINE))
    connection.executescript(
        "PRAGMA foreign_keys = OFF;"
        "BEGIN;"
        f"DROP TRIGGER IF EXISTS {table}_no_update;"
        f"DROP TRIGGER IF EXISTS {table}_no_delete;"
        + new_definition +
        f"INSERT INTO {table}_new ({shared}) SELECT {shared} FROM {table};"
        f"DROP TABLE {table};"
        f"ALTER TABLE {table}_new RENAME TO {table};"
        "COMMIT;")
    connection.executescript(schema)


def connect(database: Path) -> sqlite3.Connection:
    """Open the shared database with foreign keys on and the schema applied.

    Plans, target manifests, outputs, and decisions are protected by
    ``BEFORE UPDATE`` and ``BEFORE DELETE`` triggers (``APPEND_ONLY``).
    """
    connection = sqlite3.connect(database)
    connection.row_factory = sqlite3.Row
    schema = SCHEMA.read_text(encoding="utf-8")
    connection.executescript(schema)
    for table, required in REBUILT.items():
        _rebuild(connection, schema, table, required)
    for table, columns in ADDED_COLUMNS.items():
        present = {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}
        for column, definition in columns.items():
            if column not in present:
                with connection:
                    connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def get_build(connection: sqlite3.Connection, build_id: str) -> sqlite3.Row:
    """Return one build row, accepting a unique prefix of its ID."""
    rows = connection.execute(
        "SELECT * FROM builds WHERE build_id LIKE ? || '%'", (build_id,)
    ).fetchall()
    if not rows:
        raise StateError(f"no build matches {build_id!r}")
    if len(rows) > 1:
        raise StateError(f"build ID prefix {build_id!r} is ambiguous")
    return rows[0]


def list_builds(
    connection: sqlite3.Connection, states: frozenset[str] | None = None
) -> list[sqlite3.Row]:
    """Return builds, optionally only those in the given states."""
    rows = connection.execute("SELECT * FROM builds ORDER BY created_at").fetchall()
    return [row for row in rows if states is None or row["state"] in states]


def handoff_of(build: sqlite3.Row) -> dict[str, Any]:
    """Return the handoff document a build was created from."""
    return json.loads(build["handoff_json"])


def record_event(
    connection: sqlite3.Connection,
    build_id: str,
    from_state: str | None,
    to_state: str,
    actor: str,
    reason: str,
    detail: dict[str, Any] | None = None,
) -> None:
    """Append one entry to a build's history."""
    connection.execute(
        "INSERT INTO build_events (event_id, build_id, from_state, to_state, actor, "
        "reason, detail_json, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (str(uuid4()), build_id, from_state, to_state, actor, reason,
         json.dumps(detail or {}, sort_keys=True), utc_now()),
    )


def transition(
    connection: sqlite3.Connection,
    build_id: str,
    to_state: str,
    actor: str,
    reason: str,
    detail: dict[str, Any] | None = None,
) -> None:
    """Move a build to a new state if the transition table allows it."""
    build = get_build(connection, build_id)
    current = build["state"]
    if to_state not in TRANSITIONS[current]:
        raise StateError(f"build {build['build_id']} cannot move from {current} to {to_state}")
    updated = connection.execute(
        "UPDATE builds SET state = ?, updated_at = ? WHERE build_id = ? AND state = ?",
        (to_state, utc_now(), build["build_id"], current),
    ).rowcount
    if updated != 1:
        raise StateError(f"build {build['build_id']} changed state concurrently; "
                         f"it is no longer {current}")
    record_event(connection, build["build_id"], current, to_state, actor, reason, detail)


def create_build(
    connection: sqlite3.Connection,
    handoff: Handoff,
    origin: str,
    currency_checked: bool,
    actor: str = "grigori",
) -> tuple[str, bool]:
    """Register a validated handoff and return ``(build_id, created)``.

    A handoff that is already registered is not re-created. If the same
    handoff ID arrives with different content, that conflict is an error.
    """
    existing = connection.execute(
        "SELECT build_id, handoff_sha256 FROM builds WHERE handoff_id = ?",
        (handoff.handoff_id,),
    ).fetchone()
    if existing:
        if existing["handoff_sha256"] != handoff.content_sha256:
            raise StateError(
                f"handoff {handoff.handoff_id} was already received with different content"
            )
        return existing["build_id"], False
    build_id = str(uuid4())
    now = utc_now()
    connection.execute(
        "INSERT INTO builds (build_id, handoff_id, cve_id, source_revision, source_sha256, "
        "handoff_sha256, handoff_json, handoff_origin, currency_checked, state, "
        "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'received', ?, ?)",
        (build_id, handoff.handoff_id, handoff.cve_id, handoff.revision,
         handoff.source_sha256, handoff.content_sha256,
         json.dumps(handoff.payload, sort_keys=True), origin,
         int(currency_checked), now, now),
    )
    record_event(connection, build_id, None, "received", actor,
                 f"handoff received from {origin}",
                 {"currency_checked": currency_checked})
    return build_id, True


def record_rejection(
    connection: sqlite3.Connection,
    origin: str,
    kind: str,
    reason: str,
    payload: Any,
) -> None:
    """Retain why an incoming handoff was refused, with its content hash."""
    handoff_id = payload.get("handoff_id") if isinstance(payload, dict) else None
    try:
        digest = canonical_sha256(payload)
    except (TypeError, ValueError):
        digest = None
    connection.execute(
        "INSERT INTO intake_rejections (rejection_id, origin, handoff_id, kind, reason, "
        "payload_sha256, rejected_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (str(uuid4()), origin, handoff_id if isinstance(handoff_id, str) else None,
         kind, reason, digest, utc_now()),
    )


PLACEHOLDER_TOKEN = re.compile(r"<[^<>]{1,40}>")
PLACEHOLDER_WORDS = frozenset({
    "?", "-", "...", "n/a", "na", "none", "null", "test", "tbd", "todo", "why", "x",
    "xxx", "reason", "rationale", "your-id", "reviewer", "id",
})
MIN_RATIONALE_CHARACTERS = 10


def require_human_input(reviewer_id: str, rationale: str) -> tuple[str, str]:
    """Refuse blank or placeholder reviewer IDs and rationales.

    Human decisions are research evidence and cannot be edited later, so a
    copied template value such as ``<why>`` is rejected before it is stored.
    Returns the stripped values.
    """
    reviewer_id, rationale = reviewer_id.strip(), rationale.strip()
    if not reviewer_id or PLACEHOLDER_TOKEN.search(reviewer_id) \
            or reviewer_id.lower() in PLACEHOLDER_WORDS:
        raise StateError(f"reviewer ID {reviewer_id!r} is blank or a placeholder")
    if not rationale or PLACEHOLDER_TOKEN.search(rationale) \
            or rationale.lower().strip(".!") in PLACEHOLDER_WORDS:
        raise StateError(f"rationale {rationale!r} is blank or a placeholder; "
                         "state the actual reason")
    if len(rationale) < MIN_RATIONALE_CHARACTERS or len(rationale.split()) < 2:
        raise StateError(f"rationale {rationale!r} is too short; state the actual reason "
                         f"in at least two words and {MIN_RATIONALE_CHARACTERS} characters")
    return reviewer_id, rationale


def record_decision(
    connection: sqlite3.Connection,
    build_id: str,
    kind: str,
    reviewer_id: str,
    rationale: str,
    evidence: dict[str, Any] | None = None,
) -> None:
    """Append a human decision. Blank or placeholder input is refused."""
    reviewer_id, rationale = require_human_input(reviewer_id, rationale)
    connection.execute(
        "INSERT INTO build_decisions (decision_id, build_id, kind, reviewer_id, rationale, "
        "decided_at, evidence_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (str(uuid4()), build_id, kind, reviewer_id, rationale, utc_now(),
         json.dumps(evidence or {}, sort_keys=True)),
    )


def latest_plan(connection: sqlite3.Connection, build_id: str) -> sqlite3.Row | None:
    """Return the most recently recorded plan for a build."""
    return connection.execute(
        "SELECT * FROM build_plans WHERE build_id = ? ORDER BY plan_version DESC LIMIT 1",
        (build_id,),
    ).fetchone()


def decisions(connection: sqlite3.Connection, build_id: str) -> list[sqlite3.Row]:
    """Return every human decision recorded for a build, oldest first."""
    return connection.execute(
        "SELECT * FROM build_decisions WHERE build_id = ? ORDER BY decided_at",
        (build_id,),
    ).fetchall()


def events(connection: sqlite3.Connection, build_id: str) -> list[sqlite3.Row]:
    """Return a build's state history, oldest first."""
    return connection.execute(
        "SELECT * FROM build_events WHERE build_id = ? ORDER BY occurred_at, rowid",
        (build_id,),
    ).fetchall()


def store_output(
    connection: sqlite3.Connection, build_id: str, kind: str, payload: dict[str, Any]
) -> str:
    """Append a generated output document and return its ID."""
    output_id = str(uuid4())
    connection.execute(
        "INSERT INTO build_outputs (output_id, build_id, kind, payload_json, payload_sha256, "
        "created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (output_id, build_id, kind, json.dumps(payload, sort_keys=True),
         canonical_sha256(payload), utc_now()),
    )
    return output_id


def latest_output(
    connection: sqlite3.Connection, build_id: str, kind: str
) -> dict[str, Any] | None:
    """Return the newest output of one kind for a build."""
    row = connection.execute(
        "SELECT payload_json FROM build_outputs WHERE build_id = ? AND kind = ? "
        "ORDER BY created_at DESC, rowid DESC LIMIT 1",
        (build_id, kind),
    ).fetchone()
    return json.loads(row["payload_json"]) if row else None
