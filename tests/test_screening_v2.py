"""Tests for screening rules version 2, re-screening, and handoff holds."""

import json
import sqlite3
import unittest
import unittest.mock
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from tests.screening_fakes import SOURCES, fixed, offline, quiet
from goetia.__main__ import _initialize_database
from goetia.amon import rescreen, review_pending, screen_inventory
from goetia.marchosias import _parse_exploitdb, _parse_metasploit
from goetia.orobas import (RULES_VERSION, Check, Sources, advisory_lines,
                           classify_repository, decide, now, scan_advisory)
from grigori import ramiel, sariel, semjaza
from mephisto import active_hold, screening_summary


def check(source: str, status: str = "none", signal: str = "none") -> Check:
    return Check(source, "q", now(), status, signal)


class RulesTest(unittest.TestCase):
    def test_decision_precedence(self) -> None:
        self.assertEqual(decide([check("a"), check("b")])[0], "prepared")
        self.assertEqual(decide([check("a", "found", "weak"), check("b")])[0], "pending")
        self.assertEqual(decide([check("a", "found", "strong"), check("b", "error")])[0],
                         "rejected")
        self.assertEqual(decide([check("a", "found", "weak"), check("b", "error")])[0], "error")
        self.assertEqual(decide([check("a", "found", "weak"),
                                 check("b", "not_checked")])[0], "incomplete")

    def test_sources_keep_weak_matches(self) -> None:
        header = ("id,description,date_published,verified,codes,source_url,application_url\n")
        edb = _parse_exploitdb((header + "1,x,2020-01-01,0,CVE-2020-0001,,\n"
                                         "2,x,2020-01-01,1,CVE-2020-0002,,\n").encode())
        self.assertEqual((edb["CVE-2020-0001"]["verified"], edb["CVE-2020-0002"]["verified"]),
                         (False, True))
        msf = _parse_metasploit(json.dumps({
            "exploit/a": {"type": "exploit", "rank": "normal", "references": ["CVE-2020-0003"]},
            "auxiliary/b": {"type": "auxiliary", "rank": "excellent",
                            "references": [["CVE", "2020-0004"]]},
            "exploit/c": {"type": "exploit", "rank": 600, "references": ["CVE-2020-0005"]},
            "post/d": {"type": "post", "rank": "excellent", "references": ["CVE-2020-0006"]},
        }).encode())
        self.assertFalse(msf["CVE-2020-0003"]["verified"])
        self.assertFalse(msf["CVE-2020-0004"]["verified"])
        self.assertTrue(msf["CVE-2020-0005"]["verified"])
        self.assertNotIn("CVE-2020-0006", msf)

    def test_advisory_scan_splits_by_certainty(self) -> None:
        strong, findings = scan_advisory(["### Impact", "text", "### PoC", "details"])
        self.assertEqual(strong, "strong")
        self.assertEqual(findings[0], {"kind": "exploit_section_heading", "line": 3,
                                       "heading": "PoC"})
        weak, findings = scan_advisory(["## Steps to reproduce", "curl -X POST https://h/x",
                                        "GET /admin HTTP/1.1", "see the PoC linked"])
        self.assertEqual(weak, "weak")
        self.assertEqual([f["kind"] for f in findings],
                         ["reproduction_steps", "curl_command", "raw_http_request",
                          "poc_mention"])
        self.assertNotIn("text", json.dumps(findings))
        self.assertEqual(scan_advisory(["Upgrade to 4.8.1.", "Use curl to download it."]),
                         ("none", []))
        lines = advisory_lines(b"<html><h3>Proof of Concept</h3><p>x</p></html>", "text/html")
        self.assertEqual(scan_advisory(lines)[0], "strong")
        for empty in (["### PoC", "", "### Impact", "text"], ["### PoC", "_No response_"]):
            signal, findings = scan_advisory(empty)
            self.assertEqual((signal, findings[0]["kind"]), ("none", "empty_exploit_heading"))

    def test_cve_list_signals_and_missing_token(self) -> None:
        sources = Sources(github_token=None)
        record = {"cve_list_sha256": "a" * 64, "cve_list": {"containers": {
            "cna": {"references": [{"url": "https://x.test/e", "tags": ["exploit"]}]},
            "adp": [{"metrics": [{"other": {"content": {"options": [
                {"Exploitation": "active"}]}}}]}]}}}
        result = sources.cve_list_signals("CVE-2020-0001", record)
        self.assertEqual((result.signal, len(result.findings)), ("strong", 2))
        record["cve_list"]["containers"]["adp"] = []
        self.assertEqual(sources.cve_list_signals("CVE-2020-0001", record).signal, "weak")
        search = sources.github_search("CVE-2020-0001", record)
        self.assertEqual((search.status, search.error), ("not_checked", "GITHUB_TOKEN is not set"))

    def test_repository_classification(self) -> None:
        def repo(name: str, description: str = "", topics: tuple = ()) -> dict[str, Any]:
            return {"full_name": f"o/{name}", "name": name, "description": description,
                    "topics": list(topics), "html_url": f"https://github.com/o/{name}"}
        cve = "CVE-2099-0001"
        cases = [
            (repo("CVE-2099-0001"), ("repository_named_after_cve", "strong")),
            (repo("lab", "PoC for CVE-2099-0001"), ("exploit_or_poc_repository", "strong")),
            (repo("exploits", "", ("cve-2099-0001",)), ("exploit_or_poc_repository", "strong")),
            (repo("CVE-2099-0001-scanner"), ("detection_patch_or_news", "none")),
            (repo("feed", "news: CVE-2099-0001"), ("detection_patch_or_news", "none")),
            (repo("app", "upgrade for CVE-2099-0001"), ("mention", "weak")),
        ]
        for item, expected in cases:
            found = classify_repository(cve, item)
            self.assertEqual((found["kind"], found["signal"]), expected, item["full_name"])
        self.assertIsNone(classify_repository(cve, repo("CVE-2099-0002", "PoC")))
        self.assertIsNone(classify_repository("CVE-2099-1240", repo("CVE-2099-124024-POC")))
        self.assertIsNone(classify_repository("CVE-2099-5431", repo("cve-2099-54316-lab")))

    def test_batched_github_search_attributes_results(self) -> None:
        calls: list[str] = []
        items = [{"full_name": "a/CVE-2099-0001", "name": "CVE-2099-0001", "description": "",
                  "html_url": "u"},
                 {"full_name": "b/x", "name": "x", "description": "notes on CVE-2099-0002",
                  "html_url": "u"}]

        def request(url: str, token: str, maximum: int) -> tuple[int, bytes, str]:
            calls.append(url)
            return 200, json.dumps({"total_count": 2, "incomplete_results": False,
                                    "items": items}).encode(), "application/json"
        sources = Sources(github_token="t", request=request)
        with unittest.mock.patch("goetia.orobas.GITHUB_SEARCH_INTERVAL", 0):
            sources._search_batch(["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"])
        self.assertEqual(len(calls), 1)
        results = {cve: sources.github_search(cve, {}) for cve in
                   ("CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003")}
        self.assertEqual({cve: r.signal for cve, r in results.items()},
                         {"CVE-2099-0001": "strong", "CVE-2099-0002": "weak",
                          "CVE-2099-0003": "none"})
        self.assertEqual(len(calls), 1)
        self.assertIn("OR", results["CVE-2099-0003"].query)


def record(cve_id: str) -> dict[str, Any]:
    return {"type": "cve", "inventory_status": "in_window", "record_id": cve_id,
            "cve_list_sha256": cve_id[-1] * 64,
            "cve_list": {"cveMetadata": {"cveId": cve_id, "state": "PUBLISHED",
                                         "datePublished": "2099-01-01T00:00:00Z"},
                         "containers": {"cna": {
                             "affected": [{"vendor": "V", "product": "P",
                                           "versions": [{"version": "1"}]}],
                             "descriptions": [{"lang": "en", "value": "Fixture."}],
                             "references": [{"url": "https://x.test/a"}]}}}}


def checks_with(overrides: dict[str, dict[str, Check]]) -> dict[str, Any]:
    """Quiet checks, except per-CVE outcomes given in ``overrides[source][cve]``."""
    def make(source: str) -> Any:
        def run(cve_id: str, data: dict) -> Check:
            return overrides.get(source, {}).get(cve_id) or quiet(source)(cve_id, data)
        return run
    return {source: make(source) for source in SOURCES}


class RescreenTest(unittest.TestCase):
    def setUp(self) -> None:
        offline(self)
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "leviathan.sqlite3"
        _initialize_database(self.database)
        self.cves = ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0004"]
        counts = screen_inventory(({"batch_id": "b", "source": {}},
                                   [record(cve) for cve in self.cves], {}), self.database)
        self.assertEqual(counts["prepared"], 4)
        with closing(sariel.connect(self.database)) as connection:
            self.builds = {r["cve_id"]: r["build_id"] for r in semjaza.intake_database(connection)}

    def outcomes(self) -> dict[str, dict[str, Check]]:
        return {
            "cisa_kev": {"CVE-2099-0001": check("cisa_kev", "found", "strong")},
            "poc_in_github": {"CVE-2099-0002": check("poc_in_github", "found", "weak")},
            "github_search": {"CVE-2099-0003": check("github_search", "not_checked")},
        }

    def test_dry_run_reports_and_changes_nothing(self) -> None:
        result = rescreen(self.database, checks=checks_with(self.outcomes()), dry_run=True)
        self.assertEqual(result["before"], {"prepared": 4})
        self.assertEqual(result["after"], {"incomplete": 1, "pending": 1, "prepared": 1,
                                           "rejected": 1})
        self.assertEqual(result["rejected"], ["CVE-2099-0001"])
        self.assertEqual(result["after_if_unchecked_sources_find_nothing"],
                         {"pending": 1, "prepared": 2, "rejected": 1})
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(connection.execute(
                "SELECT count(*) FROM screening_checks WHERE run_id LIKE 'rescreen-%'"
            ).fetchone()[0], 0)
            self.assertEqual(connection.execute(
                "SELECT count(*) FROM handoff_holds").fetchone()[0], 0)

    def test_rescreen_withdraws_holds_and_releases(self) -> None:
        result = rescreen(self.database, checks=checks_with(self.outcomes()))
        self.assertEqual(result["handoffs"], {"tombstoned": 1, "held": 2, "released": 0})
        with closing(sariel.connect(self.database)) as connection:
            self.assertEqual(semjaza.reconcile(connection)["excluded_now"],
                             [self.builds["CVE-2099-0001"]])
            build = sariel.get_build(connection, self.builds["CVE-2099-0002"])
            self.assertIn("screening pending", active_hold(connection, build["handoff_id"]))
            with self.assertRaises(ramiel.EligibilityError):
                ramiel.gate(connection, build["build_id"], ramiel.settings(
                    {"GRIGORI_SELECTION_DATE": "2099-01-02"}.get), "muhammad", True,
                    "trying to bypass the hold")
            with self.assertRaises(sariel.StateError):
                semjaza.plan_build(connection, build["build_id"], Path("missing.json"), "t")
            clean = sariel.get_build(connection, self.builds["CVE-2099-0004"])
            assessment = ramiel.gate(connection, clean["build_id"], ramiel.settings(
                {"GRIGORI_SELECTION_DATE": "2099-01-02"}.get), "muhammad")
            sources = {c["source"] for c in assessment["screening"]["checks"]}
            self.assertEqual(sources, set(SOURCES))
            self.assertEqual(assessment["screening"]["rules_version"], RULES_VERSION)
            self.assertTrue(all(c["query"] and c["checked_at"]
                                for c in assessment["screening"]["checks"]))

        answers = iter(("prepare", "muhammad", "listed repository is an unrelated scanner"))
        self.assertEqual(review_pending(self.database, input_fn=lambda _: next(answers),
                                        output_fn=lambda _: None)["prepared"], 1)
        complete = checks_with({})
        second = rescreen(self.database, checks=complete)
        self.assertEqual(second["transitions"], {"incomplete -> prepared": 1,
                                                 "prepared -> prepared": 1})
        self.assertEqual(second["skipped_reviewed"], 1)
        with closing(sariel.connect(self.database)) as connection:
            for cve in ("CVE-2099-0002", "CVE-2099-0003"):
                build = sariel.get_build(connection, self.builds[cve])
                self.assertIsNone(active_hold(connection, build["handoff_id"]), cve)
            history = connection.execute(
                "SELECT d.previous, d.decision FROM screening_decisions AS d "
                "JOIN screening_results AS s USING (screening_id) WHERE s.record_id = ? "
                "ORDER BY d.decided_at, d.rowid", ("CVE-2099-0002",)).fetchall()
            self.assertEqual([tuple(row) for row in history],
                             [(None, "prepared"), ("prepared", "pending"),
                              ("pending", "prepared")])
            summary = screening_summary(connection, "b", "CVE-2099-0001")
            self.assertEqual(summary["decision"], "rejected")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE screening_decisions SET decision = 'prepared'")


if __name__ == "__main__":
    unittest.main()
