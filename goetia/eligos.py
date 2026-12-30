"""Apply the disclosure-age selection policy before a handoff is published.

When Goetia is about to publish a prepared CVE, ``decide`` assesses the
CVE List ``datePublished`` against the policy in ``config.json``
(``goetia.disclosure_window_days``) on the current UTC date and appends
the decision to ``selection_decisions``: the policy, the selection date,
the disclosure date and age, the result, who decided, and when. Only an
eligible decision lets the handoff be published.

A CVE outside the window is published only with a recorded override: a
named person and a written reason, given on the CLI with
``--handoff CVE_ID --allow-old --reason "..."``. The Builder honors the
decision as recorded, so time spent waiting to build never changes it.
Handoffs that were already published before this policy existed get no
retroactive decision.
"""

import json
import sqlite3
from datetime import UTC, date, datetime
from typing import Any
from uuid import uuid4

from mephisto import selection_decision
from mephisto.wagner import assess_disclosure, disclosure_policy

PLACEHOLDERS = frozenset({"", "todo", "tbd", "n/a", "none", "reason", "why"})


def utc_today() -> date:
    """Return the current UTC date, the selection date of a routine decision."""
    return datetime.now(UTC).date()


class OverrideError(ValueError):
    """An override lacks a named person or a written reason."""


def check_override(by: str, reason: str) -> tuple[str, str]:
    """Refuse a blank or placeholder override person or reason."""
    by, reason = (by or "").strip(), (reason or "").strip()
    if by.lower() in PLACEHOLDERS or by.startswith("<"):
        raise OverrideError(f"override person {by!r} is blank or a placeholder")
    if reason.lower() in PLACEHOLDERS or reason.startswith("<") or len(reason) < 10:
        raise OverrideError(f"override reason {reason!r} is blank, a placeholder, or too short")
    return by, reason


def decide(
    connection: sqlite3.Connection,
    handoff_id: str,
    record_id: str,
    payload: dict[str, Any],
    actor: str = "goetia",
    today: date | None = None,
    override: tuple[str, str] | None = None,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return the selection decision for a handoff, recording a new one if needed.

    An earlier eligible decision stands. An earlier ineligible decision is
    kept unless an override is given or its date could not be assessed.
    """
    existing = selection_decision(connection, handoff_id)
    if existing and (existing["eligible"] or (
            override is None and existing["status"] in ("inside", "outside"))):
        return existing
    policy = policy or disclosure_policy()
    selection = today or utc_today()
    assessment = assess_disclosure((payload.get("cve") or {}).get("date_published"),
                                   selection, policy["window_days"])
    eligible = assessment["inside"]
    override_by = override_reason = None
    if override is not None and not eligible:
        override_by, override_reason = check_override(*override)
        eligible = True
    decided_at = datetime.now(UTC).isoformat()
    connection.execute(
        "INSERT INTO selection_decisions (selection_id, handoff_id, record_id, policy_json, "
        "selection_date, disclosed_at, age_days, status, eligible, override_by, "
        "override_reason, decided_by, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (str(uuid4()), handoff_id, record_id, json.dumps(policy, sort_keys=True),
         assessment["selection_date"], assessment["disclosed_at"], assessment.get("age_days"),
         assessment["status"], int(eligible), override_by, override_reason, actor, decided_at))
    return selection_decision(connection, handoff_id) or {}
