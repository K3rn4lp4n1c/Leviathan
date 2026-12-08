"""Offline stand-ins for the screening sources, for tests."""

from typing import Any
from unittest import TestCase
from unittest.mock import patch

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


def offline(test: TestCase) -> None:
    """Make every default screening source quiet for the rest of a test."""
    patcher = patch("goetia.amon.Sources", QuietSources)
    patcher.start()
    test.addCleanup(patcher.stop)
