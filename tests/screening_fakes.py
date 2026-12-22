"""Offline stand-ins for the screening sources, for tests."""

from typing import Any
from unittest import TestCase
from unittest.mock import patch

from goetia import eligos
from goetia.orobas import Check, CheckFn, now

SOURCES = ("exploitdb", "metasploit", "cisa_kev", "poc_in_github", "github_search",
           "nvd_exploit_references", "cve_list_signals", "advisory_text")
WEAK_EXPLOITDB = {"verified": False, "matches": [{"id": "1", "verified": "0"}]}


def quiet(source: str) -> CheckFn:
    """Return a check that always finds nothing."""
    return lambda cve_id, record: Check(source, cve_id, now(), "none", "none")


def fixed(source: str, status: str, signal: str, **extra: Any) -> CheckFn:
    """Return a check with a fixed outcome."""
    return lambda cve_id, record: Check(source, cve_id, now(), status, signal, **extra)


class QuietSources:
    """Replaces ``goetia.orobas.Sources``: every source answers with no signal."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        pass

    def prepare(self, cve_ids: list[str]) -> None:
        pass

    def checks(self) -> dict[str, CheckFn]:
        return {source: quiet(source) for source in SOURCES}


def select_everything(date_published: Any, selection: Any, window_days: int) -> dict[str, Any]:
    """Assess like the real rule but call every CVE inside the window."""
    real = ASSESS(date_published, selection, window_days)
    return {**real, "status": "inside", "inside": True}


ASSESS = eligos.assess_disclosure


def offline(test: TestCase, select_all: bool = True) -> None:
    """Make every default screening source quiet for the rest of a test.

    With ``select_all`` (the default), the disclosure-age selection policy
    selects every CVE, for tests that are not about selection.
    """
    patchers = [patch("goetia.amon.Sources", QuietSources)]
    if select_all:
        patchers.append(patch("goetia.eligos.assess_disclosure", select_everything))
    for patcher in patchers:
        patcher.start()
        test.addCleanup(patcher.stop)
