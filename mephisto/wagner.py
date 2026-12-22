"""Read the checked-in study configuration and apply the disclosure-age rule.

``config.json`` at the repository root holds study settings that every
run must agree on and that belong in version control: the Collector's
disclosure-age window and the Builder's model ID, API base, and
host routing. API keys
and other credentials stay in ``.env`` and never appear here.

``assess_disclosure`` is the disclosure-age rule: a CVE is inside the
window when its CVE List ``datePublished`` falls within
``disclosure_window_days`` before the selection date. The Collector
applies it when it selects a CVE for handoff; the Builder applies it only
to handoffs that carry no Collector decision, using the date it received
them.
"""

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

CONFIG = Path(__file__).resolve().parent.parent / "config.json"
DEFAULT_WINDOW_DAYS = 90
POLICY_VERSION = "1"


def study_config(path: Path = CONFIG) -> dict[str, Any]:
    """Return the study configuration, or an empty one if the file is missing."""
    if not path.is_file():
        return {}
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError(f"{path} must hold a JSON object")
    return document


def section(name: str, path: Path = CONFIG) -> dict[str, Any]:
    """Return one stage's section of the study configuration."""
    value = study_config(path).get(name, {})
    if not isinstance(value, dict):
        raise ValueError(f"{path}: {name!r} must be a JSON object")
    return value


def disclosure_policy(path: Path = CONFIG) -> dict[str, Any]:
    """Return the disclosure-age policy as it is recorded with each decision."""
    days = section("goetia", path).get("disclosure_window_days", DEFAULT_WINDOW_DAYS)
    if isinstance(days, bool) or not isinstance(days, int) or days < 1:
        raise ValueError(f"goetia.disclosure_window_days must be a positive whole number, "
                         f"not {days!r}")
    return {"version": POLICY_VERSION, "window_days": days,
            "disclosure_date": "CVE List datePublished",
            "rule": f"disclosed within {days} days before the selection date"}


def disclosed_at(date_published: Any) -> datetime | None:
    """Parse a CVE List ``datePublished`` value as a UTC time."""
    if not isinstance(date_published, str):
        return None
    try:
        published = datetime.fromisoformat(date_published.replace("Z", "+00:00"))
    except ValueError:
        return None
    if published.utcoffset() is None:
        published = published.replace(tzinfo=UTC)
    return published.astimezone(UTC)


def assess_disclosure(date_published: Any, selection: date, window_days: int) -> dict[str, Any]:
    """Return whether a CVE was disclosed inside the window before ``selection``."""
    start = selection - timedelta(days=window_days)
    published = disclosed_at(date_published)
    result: dict[str, Any] = {"selection_date": selection.isoformat(),
                              "window_days": window_days, "window_start": start.isoformat(),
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
