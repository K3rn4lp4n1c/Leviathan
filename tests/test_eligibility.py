"""Tests for the disclosure-window rule and single-CVE Goetia handoffs."""

import io
import json
import sqlite3
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from goetia.__main__ import _initialize_database
from tests.screening_fakes import offline
from goetia.vassago import RequestError, request_handoff
from grigori import __main__ as cli
from grigori import penemue, ramiel, sariel, semjaza
from grigori.azazel import SimulatedEngine

FIXTURES = Path(__file__).parent / "fixtures" / "grigori"
NOT_FOUND = {"verified": False}


def window(selection: str = "2099-03-01", days: int = 90) -> dict[str, Any]:
    return ramiel.settings({"GRIGORI_SELECTION_DATE": selection,
                            "GRIGORI_WINDOW_DAYS": str(days)}.get)


def handoff(published: str, cve: str = "CVE-2099-0001") -> dict[str, Any]:
    document = json.loads((FIXTURES / "handoff.json").read_text())
    document["cve"]["date_published"] = published
    document["record_id"] = document["cve"]["id"] = cve
    document["handoff_id"] = f"handoff:test:{cve}:1:{'a' * 64}"
    return document


class SettingsTest(unittest.TestCase):
    def test_defaults_and_validation(self) -> None:
        defaults = ramiel.settings(lambda name: None, today=date(2026, 12, 6))
        self.assertEqual(defaults, {"selection_date": "2026-12-06",
                                    "selection_date_source": "check date", "window_days": 90})
        self.assertEqual(window()["selection_date_source"], "config")
        for bad in ({"GRIGORI_WINDOW_DAYS": "0"}, {"GRIGORI_WINDOW_DAYS": "ninety"},
                    {"GRIGORI_SELECTION_DATE": "12/06/2026"}):
            with self.assertRaises(ValueError, msg=bad):
                ramiel.settings(bad.get)

    def test_assessment_boundaries(self) -> None:
        rule = window("2099-03-01", 90)
        self.assertEqual(rule["selection_date"], "2099-03-01")
        cases = {"2098-12-01T00:00:00Z": "inside", "2098-11-30T23:59:59Z": "outside",
                 "2099-03-01T23:00:00Z": "inside", "2099-03-02T00:00:00Z": "after_selection_date",
                 "not a date": "unresolved_date"}
        for published, status in cases.items():
            self.assertEqual(ramiel.assess(handoff(published), rule)["status"], status, published)
        self.assertEqual(ramiel.assess(handoff("2099-02-01T00:00:00Z"), rule)["age_days"], 28)


class WindowWorkflowTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "leviathan.sqlite3"
        self.connection = sariel.connect(self.database)
        self.addCleanup(self.connection.close)
        self.ids = {}
        for cve, published in (("CVE-2099-0001", "2099-02-15T00:00:00Z"),
                               ("CVE-2099-0002", "2098-06-01T00:00:00Z"),
                               ("CVE-2099-0003", "2098-05-01T00:00:00Z")):
            result = semjaza.intake_document(self.connection, handoff(published, cve), "test",
                                             check=False)
            self.ids[cve] = result["build_id"]

    def test_apply_window_excludes_and_logs(self) -> None:
        with self.connection:
            sariel.transition(self.connection, self.ids["CVE-2099-0003"], "excluded", "tester",
                              "already excluded before the window rule")
        summary = ramiel.apply_window(self.connection, window())
        self.assertEqual(summary["inside"], 1)
        self.assertEqual([item["cve_id"] for item in summary["excluded"]], ["CVE-2099-0002"])
        self.assertEqual(summary["skipped"]["terminal"], 1)
        old = sariel.get_build(self.connection, self.ids["CVE-2099-0002"])
        self.assertEqual(old["state"], "excluded")
        last = sariel.events(self.connection, old["build_id"])[-1]
        self.assertEqual(last["reason"], "outside disclosure window")
        self.assertEqual(json.loads(last["detail_json"])["eligibility"]["status"], "outside")
        report = sariel.latest_output(self.connection, old["build_id"], "exception_report")
        self.assertEqual(report["reason"], "outside disclosure window")
        self.assertEqual(ramiel.apply_window(self.connection, window())["excluded"], [])

    def test_gate_refuses_old_cves_without_a_justified_override(self) -> None:
        old = self.ids["CVE-2099-0002"]
        with self.assertRaises(ramiel.EligibilityError):
            ramiel.gate(self.connection, old, window(), "muhammad")
        with self.assertRaises(ValueError):
            ramiel.gate(self.connection, old, window(), "muhammad", allow_old=True)
        with self.assertRaises(sariel.StateError):
            ramiel.gate(self.connection, old, window(), "muhammad", True, "<why>")
        with self.assertRaises(ValueError):
            ramiel.gate(self.connection, old, window(), "muhammad", reason="no flag given")
        assessment = ramiel.gate(self.connection, old, window(), "muhammad", True,
                                 "pilot smoke test, not in frozen sample")
        self.assertEqual(assessment["override"]["reason"], "pilot smoke test, not in frozen sample")
        self.assertEqual(ramiel.latest(self.connection, old)["override"]["by"], "muhammad")
        self.assertEqual(ramiel.apply_window(self.connection, window())["skipped"]["override"], 1)
        self.assertEqual(sariel.get_build(self.connection, old)["state"], "received")
        inside = ramiel.gate(self.connection, self.ids["CVE-2099-0001"], window(), "muhammad")
        self.assertNotIn("override", inside)

    def test_manifest_records_window_and_override(self) -> None:
        old = self.ids["CVE-2099-0002"]
        ramiel.gate(self.connection, old, window(), "muhammad", True,
                    "pilot smoke test, not in frozen sample")
        recipe = json.loads((FIXTURES / "recipe.json").read_text())
        recipe["cve_id"] = "CVE-2099-0002"
        path = Path(self.database.parent) / "recipe.json"
        path.write_text(json.dumps(recipe))
        semjaza.plan_build(self.connection, old, path, "tester", simulate=True,
                           inventory={"tools": {}})
        semjaza.run_build(self.connection, old, SimulatedEngine(), "tester")
        manifest = penemue.latest_targets(self.connection, old)["vulnerable"]
        self.assertEqual(manifest["eligibility"]["selection_date"], "2099-03-01")
        self.assertEqual(manifest["eligibility"]["window_days"], 90)
        self.assertEqual(manifest["eligibility"]["override"]["reason"],
                         "pilot smoke test, not in frozen sample")

    def test_cli_check_only(self) -> None:
        old = self.ids["CVE-2099-0002"][:8]
        base = ["--database", str(self.database), "agent", old]
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            self.assertEqual(cli.main([*base, "--check-only"]), 1)
            self.assertIn("--allow-old", errors.getvalue())
            self.assertEqual(cli.main([*base, "--check-only", "--allow-old", "--reason",
                                       "pilot smoke test, not in frozen sample"]), 0)
        result = json.loads(output.getvalue())
        self.assertEqual(result["eligibility"]["override"]["by"], cli.getpass.getuser())


class RequestedHandoffTest(unittest.TestCase):
    def setUp(self) -> None:
        offline(self)
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "leviathan.sqlite3"
        _initialize_database(self.database)

    def record(self, state: str = "PUBLISHED") -> bytes:
        return json.dumps({"cveMetadata": {"cveId": "CVE-2099-0005", "state": state,
                                           "datePublished": "2098-01-01T00:00:00.000Z"},
                           "containers": {"cna": {
                               "affected": [{"vendor": "Fixture", "product": "lib",
                                             "versions": [{"version": "1.0",
                                                           "status": "affected"}]}],
                               "descriptions": [{"lang": "en", "value": "Fixture flaw."}],
                               "references": [{"url": "https://example.test/fix",
                                               "tags": ["patch"]}]}}}).encode()

    def request(self, **overrides: Any) -> dict[str, Any]:
        options = {"fetch": lambda cve: self.record(), "enrich": lambda ids: {},
                   "exploitdb": lambda cve: NOT_FOUND, "metasploit": lambda cve: NOT_FOUND}
        return request_handoff("cve-2099-0005", self.database, **{**options, **overrides})

    def test_requested_cve_flows_to_grigori_intake(self) -> None:
        result = self.request()
        self.assertEqual(result["prepared"], 1)
        self.assertTrue(result["handoff_id"].startswith("handoff:requested-"))
        with closing(sariel.connect(self.database)) as connection:
            self.assertEqual(semjaza.intake_database(connection, "CVE-2099-0001"), [])
            [intake] = semjaza.intake_database(connection, "CVE-2099-0005")
            self.assertTrue(intake["accepted"], intake)
            build = sariel.get_build(connection, intake["build_id"])
            self.assertTrue(build["currency_checked"])
            self.assertEqual(ramiel.assess(sariel.handoff_of(build), window())["status"],
                             "outside")

    def test_known_poc_blocks_handoff_and_bad_records_are_refused(self) -> None:
        verified = {"verified": True}
        result = self.request(exploitdb=lambda cve: verified, metasploit=lambda cve: verified)
        self.assertEqual((result["rejected"], result["handoff_id"]), (1, None))
        with self.assertRaises(RequestError):
            self.request(fetch=lambda cve: self.record("REJECTED"))
        with self.assertRaises(RequestError):
            request_handoff("not-a-cve", self.database)
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(connection.execute("SELECT count(*) FROM handoffs").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
