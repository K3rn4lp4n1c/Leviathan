"""Honor the Collector's disclosure-age selection decision for each build.

The disclosure-age rule (CVE List ``datePublished`` within
``goetia.disclosure_window_days`` of ``config.json`` before the selection
date) is applied by the Collector when it selects a CVE, on the UTC date
of that selection (``goetia.eligos``). Grigori does not re-assess a
decision against a later date, so a build delay alone never changes
eligibility. A handoff with no Collector decision (a file intake, or one
published before the policy existed) is assessed once against the date
Grigori received it, with the same policy.

Each assessment is appended to ``build_events`` with its source, policy,
selection date, disclosure date, and result, and the newest assessment is
copied into every target manifest. ``apply_window`` excludes open builds
that are not eligible and carry no override. ``gate`` is called before a
builder-agent session: an ineligible build is refused unless a person
gives an explicit override with a written reason, which is recorded with
the assessment. Each assessment also carries the Collector's latest
screening record for the CVE and any hold; ``gate`` refuses a held
handoff, and no override lifts a hold. Holds, withdrawals, and superseded
handoffs are enforced at every later step by ``semjaza.require_current``.
"""

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

from grigori import penemue, sariel
from mephisto import active_hold, screening_summary, selection_decision
from mephisto.wagner import assess_disclosure, disclosure_policy

OUTSIDE_REASON = "outside disclosure window"
COLLECTOR_SOURCE = "Collector selection decision"
INTAKE_SOURCE = "Grigori intake date (no Collector selection decision)"


class EligibilityError(RuntimeError):
    """A build is not eligible to start under the disclosure-age selection policy."""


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


def evaluate(
    connection: sqlite3.Connection, build: sqlite3.Row, policy: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Return the build's selection assessment with its screening record and any hold.

    ``eligible`` is the Collector's decision when one exists (inside the
    window, or a recorded Collector override); otherwise the rule applied
    on the date Grigori received the handoff.
    """
    handoff = sariel.handoff_of(build)
    decision = selection_decision(connection, build["handoff_id"])
    if decision is not None:
        assessment: dict[str, Any] = {
            "source": COLLECTOR_SOURCE, "selection_id": decision["selection_id"],
            "policy": decision["policy"], "selection_date": decision["selection_date"],
            "window_days": decision["policy"].get("window_days"),
            "disclosed_at": decision["disclosed_at"], "age_days": decision["age_days"],
            "status": decision["status"], "inside": decision["status"] == "inside",
            "eligible": decision["eligible"], "decided_by": decision["decided_by"],
            "decided_at": decision["decided_at"]}
        if decision.get("override"):
            assessment["collector_override"] = decision["override"]
    else:
        policy = policy or disclosure_policy()
        received = datetime.fromisoformat(build["created_at"]).date()
        assessment = {"source": INTAKE_SOURCE, "policy": policy,
                      **assess_disclosure((handoff.get("cve") or {}).get("date_published"),
                                          received, policy["window_days"])}
        assessment["eligible"] = assessment["inside"]
    assessment["selection_date_source"] = assessment["source"]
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


def apply_window(connection: sqlite3.Connection, actor: str = "grigori") -> dict[str, Any]:
    """Exclude every open build that is not eligible and has no recorded override.

    Builds already excluded, currently building, or carrying a recorded
    override are left alone. Each exclusion is logged with its assessment
    and an exception report.
    """
    summary: dict[str, Any] = {"checked": 0, "eligible": 0, "excluded": [],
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
            assessment = evaluate(connection, build)
            if assessment["eligible"]:
                summary["eligible"] += 1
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
                                        "source": assessment["source"],
                                        "disclosed_at": assessment["disclosed_at"]})
    return summary


def gate(
    connection: sqlite3.Connection,
    build_id: str,
    actor: str,
    allow_old: bool = False,
    reason: str | None = None,
) -> dict[str, Any]:
    """Record eligibility before an agent session, or refuse to start.

    For an ineligible build, ``allow_old`` with a written ``reason`` records
    an override; without it, ``EligibilityError`` is raised.
    """
    if reason is not None and not allow_old:
        raise ValueError("--reason is only used with --allow-old")
    build = sariel.get_build(connection, build_id)
    if build["state"] in sariel.TERMINAL:
        raise EligibilityError(f"build {build['build_id']} is {build['state']}")
    assessment = evaluate(connection, build)
    if assessment["hold"]:
        raise EligibilityError(
            f"{build['cve_id']} is held by the Collector ({assessment['hold']}); resolve it "
            "with python -m goetia --review or a complete --rescreen. The disclosure-window "
            "override does not lift a screening hold")
    if assessment["eligible"]:
        reason = ("eligibility: disclosed inside the window" if assessment["inside"] else
                  "eligibility: Collector override recorded at selection")
        with connection:
            record(connection, build, actor, assessment, reason)
        return assessment
    if not allow_old:
        raise EligibilityError(
            f"{build['cve_id']} is {assessment['status'].replace('_', ' ')} "
            f"(disclosed {assessment['disclosed_at']}, selection date "
            f"{assessment['selection_date']} from the {assessment['source']}, window "
            f"{assessment['window_days']} days); "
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
