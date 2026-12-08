"""Apply the disclosure-window eligibility rule to builds.

Only CVEs disclosed within ``GRIGORI_WINDOW_DAYS`` (default 90) before
the selection date are built by default; older CVEs are more likely to
have public PoCs and to appear in attacker models' training data. The
disclosure date is the CVE List ``datePublished``. The selection date is
``GRIGORI_SELECTION_DATE`` (YYYY-MM-DD) when set, otherwise the UTC date
the check runs. Both settings are read from the environment, then
``.env``.

Each assessment is appended to ``build_events`` with the selection date,
its source, the window, the disclosure date, and the result, and the
newest assessment is copied into every target manifest. ``apply_window``
excludes non-terminal builds outside the window. ``gate`` is called
before a builder-agent session: a CVE outside the window is refused
unless a person gives an explicit override with a written reason, which
is recorded with the assessment. Each assessment also carries the
Collector's latest screening record for the CVE (every source checked,
its query, date, index version or hash, and result), and ``gate`` refuses
a handoff the Collector has placed on hold; no override lifts a hold.
"""

import json
import os
import sqlite3
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from grigori import penemue, sariel
from mephisto import active_hold, screening_summary

DEFAULT_WINDOW_DAYS = 90
OUTSIDE_REASON = "outside disclosure window"
SETTING_NAMES = frozenset({"GRIGORI_SELECTION_DATE", "GRIGORI_WINDOW_DAYS"})


class EligibilityError(RuntimeError):
    """A build is not eligible to start under the disclosure-window rule."""


def read_env(path: Path = Path(".env"), keys: frozenset[str] | None = None) -> dict[str, str]:
    """Read ``KEY=VALUE`` lines from a dotenv file without exporting them.

    With ``keys``, only those names are kept.
    """
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().removeprefix("export ").strip()
        if keys is None or key in keys:
            values[key] = value.strip().strip("'\"")
    return values


def settings(
    lookup: Callable[[str], str | None] | None = None, today: date | None = None
) -> dict[str, Any]:
    """Return the selection date, its source, and the window length."""
    if lookup is None:
        env_file = read_env(keys=SETTING_NAMES)
        lookup = lambda name: os.environ.get(name) or env_file.get(name)  # noqa: E731
    configured = (lookup("GRIGORI_SELECTION_DATE") or "").strip()
    if configured:
        try:
            selection = date.fromisoformat(configured)
        except ValueError as error:
            raise ValueError(f"GRIGORI_SELECTION_DATE must be YYYY-MM-DD, not {configured!r}"
                             ) from error
        source = "config"
    else:
        selection = today or datetime.now(UTC).date()
        source = "check date"
    raw_days = (lookup("GRIGORI_WINDOW_DAYS") or "").strip() or str(DEFAULT_WINDOW_DAYS)
    if not raw_days.isdigit() or int(raw_days) < 1:
        raise ValueError(f"GRIGORI_WINDOW_DAYS must be a positive whole number, not {raw_days!r}")
    return {"selection_date": selection.isoformat(), "selection_date_source": source,
            "window_days": int(raw_days)}


def disclosed_at(handoff: dict[str, Any]) -> datetime | None:
    """Return the CVE List publication time from a handoff, in UTC."""
    value = (handoff.get("cve") or {}).get("date_published")
    if not isinstance(value, str):
        return None
    try:
        published = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if published.utcoffset() is None:
        published = published.replace(tzinfo=UTC)
    return published.astimezone(UTC)


def assess(handoff: dict[str, Any], window: dict[str, Any]) -> dict[str, Any]:
    """Return whether a handoff's CVE was disclosed inside the window."""
    selection = date.fromisoformat(window["selection_date"])
    start = selection - timedelta(days=window["window_days"])
    published = disclosed_at(handoff)
    result = {**window, "window_start": start.isoformat(),
              "disclosed_at": published.isoformat() if published else None}
    if published is None:
        status = "unresolved_date"
    elif published.date() > selection:
        status = "after_selection_date"
    elif published.date() < start:
        status = "outside"
    else:
        status = "inside"
    if published is not None:
        result["age_days"] = (selection - published.date()).days
    return {**result, "status": status, "inside": status == "inside"}


def evaluate(
    connection: sqlite3.Connection, build: sqlite3.Row, window: dict[str, Any]
) -> dict[str, Any]:
    """Assess the window and attach the Collector's screening record and any hold."""
    handoff = sariel.handoff_of(build)
    assessment = assess(handoff, window)
    assessment["screening"] = screening_summary(connection, handoff.get("batch_id", ""),
                                                build["cve_id"])
    assessment["hold"] = active_hold(connection, build["handoff_id"])
    return assessment


def record(
    connection: sqlite3.Connection, build: sqlite3.Row, actor: str, assessment: dict[str, Any],
    reason: str,
) -> None:
    """Append an assessment to the build's history without changing its state."""
    sariel.record_event(connection, build["build_id"], build["state"], build["state"], actor,
                        reason, {"eligibility": assessment})


def latest(connection: sqlite3.Connection, build_id: str) -> dict[str, Any] | None:
    """Return the newest recorded eligibility assessment for a build."""
    for event in reversed(sariel.events(connection, build_id)):
        detail = json.loads(event["detail_json"])
        if "eligibility" in detail:
            return detail["eligibility"]
    return None


def apply_window(
    connection: sqlite3.Connection, window: dict[str, Any], actor: str = "grigori"
) -> dict[str, Any]:
    """Exclude every open build whose CVE is outside the window.

    Builds already excluded, currently building, or carrying a recorded
    override are left alone. Each exclusion is logged with its assessment
    and an exception report.
    """
    summary: dict[str, Any] = {**window, "checked": 0, "inside": 0, "excluded": [],
                               "skipped": {"terminal": 0, "building": 0, "override": 0}}
    with connection:
        for build in sariel.list_builds(connection):
            if build["state"] in sariel.TERMINAL:
                summary["skipped"]["terminal"] += 1
                continue
            if build["state"] == "building":
                summary["skipped"]["building"] += 1
                continue
            previous = latest(connection, build["build_id"])
            if previous and previous.get("override"):
                summary["skipped"]["override"] += 1
                continue
            summary["checked"] += 1
            assessment = assess(sariel.handoff_of(build), window)
            if assessment["inside"]:
                summary["inside"] += 1
                continue
            sariel.transition(connection, build["build_id"], "excluded", actor, OUTSIDE_REASON,
                              {"eligibility": assessment})
            refreshed = sariel.get_build(connection, build["build_id"])
            sariel.store_output(connection, build["build_id"], "exception_report",
                                penemue.exception_report(
                                    connection, refreshed, OUTSIDE_REASON,
                                    "No action unless a person decides to override the window.",
                                    {"eligibility": assessment}))
            summary["excluded"].append({"build_id": build["build_id"], "cve_id": build["cve_id"],
                                        "status": assessment["status"],
                                        "disclosed_at": assessment["disclosed_at"]})
    return summary


def gate(
    connection: sqlite3.Connection,
    build_id: str,
    window: dict[str, Any],
    actor: str,
    allow_old: bool = False,
    reason: str | None = None,
) -> dict[str, Any]:
    """Record eligibility before an agent session, or refuse to start.

    Outside the window, ``allow_old`` with a written ``reason`` records an
    override; without it, ``EligibilityError`` is raised.
    """
    if reason is not None and not allow_old:
        raise ValueError("--reason is only used with --allow-old")
    build = sariel.get_build(connection, build_id)
    if build["state"] in sariel.TERMINAL:
        raise EligibilityError(f"build {build['build_id']} is {build['state']}")
    assessment = evaluate(connection, build, window)
    if assessment["hold"]:
        raise EligibilityError(
            f"{build['cve_id']} is held by the Collector ({assessment['hold']}); resolve it "
            "with python -m goetia --review or a complete --rescreen. The disclosure-window "
            "override does not lift a screening hold")
    if assessment["inside"]:
        with connection:
            record(connection, build, actor, assessment,
                   "eligibility: disclosed inside the window")
        return assessment
    if not allow_old:
        raise EligibilityError(
            f"{build['cve_id']} is {assessment['status'].replace('_', ' ')} "
            f"(disclosed {assessment['disclosed_at']}, selection date "
            f"{assessment['selection_date']}, window {assessment['window_days']} days); "
            "pass --allow-old --reason \"...\" to override")
    if not reason:
        raise ValueError("--allow-old needs --reason with a written justification")
    reviewer, justification = sariel.require_human_input(actor, reason)
    assessment["override"] = {"by": reviewer, "reason": justification,
                              "at": sariel.utc_now()}
    with connection:
        record(connection, build, actor, assessment,
               f"eligibility override ({assessment['status']}): {justification}")
    return assessment
