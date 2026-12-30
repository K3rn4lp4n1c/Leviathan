"""Tests for the disclosure-age selection policy and how Grigori honors it.

Goetia makes the selection decision on the UTC date it selects a CVE;
Grigori never re-assesses that decision against a later date.
"""

import io
import json
import sqlite3
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from unittest.mock import patch

from goetia.__main__ import _initialize_database
from goetia.vassago import RequestError, request_handoff
from grigori import __main__ as cli
from grigori import penemue, ramiel, sariel, semjaza
from grigori.azazel import SimulatedEngine
from mephisto import selection_decision
from mephisto.wagner import assess_disclosure, disclosure_policy
from tests.screening_fakes import offline

FIXTURES = Path(__file__).parent / "fixtures" / "grigori"
NOT_FOUND = {"verified": False}
OVERRIDE_REASON = "pilot smoke test, not in frozen sample"


def handoff(published: str, cve: str = "CVE-2099-0001") -> dict[str, Any]:
    document = json.loads((FIXTURES / "handoff.json").read_text())
    document["cve"]["date_published"] = published
    document["record_id"] = document["cve"]["id"] = cve
    document["handoff_id"] = f"handoff:test:{cve}:1:{'a' * 64}"
    return document


def days_ago(days: int) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).isoformat()


class PolicyTest(unittest.TestCase):
    def test_assessment_boundaries(self) -> None:
        selection = date(2099, 3, 1)
        cases = {"2098-12-01T00:00:00Z": "inside", "2098-11-30T23:59:59Z": "outside",
                 "2099-03-01T23:00:00Z": "inside", "2099-03-02T00:00:00Z": "after_selection_date",
                 "not a date": "unresolved_date", None: "unresolved_date"}
        for published, status in cases.items():
            self.assertEqual(assess_disclosure(published, selection, 90)["status"], status,
                             published)
        self.assertEqual(assess_disclosure("2099-02-01T00:00:00Z", selection, 90)["age_days"], 28)

    def test_policy_comes_from_config(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            self.assertEqual(disclosure_policy(path)["window_days"], 90)
            path.write_text(json.dumps({"goetia": {"disclosure_window_days": 120}}))
            policy = disclosure_policy(path)
            self.assertEqual(policy["window_days"], 120)
            self.assertIn("120 days", policy["rule"])
            for bad in (0, "ninety", True):
                path.write_text(json.dumps({"goetia": {"disclosure_window_days": bad}}))
                with self.assertRaises(ValueError, msg=bad):
                    disclosure_policy(path)
        self.assertEqual(disclosure_policy()["window_days"], 90, "checked-in config.json")


class CollectorSelectionTest(unittest.TestCase):
    """Goetia decides on the selection date; Grigori honors the decision later."""

    def setUp(self) -> None:
        offline(self, select_all=False)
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

    def request(self, today: date, **overrides: Any) -> dict[str, Any]:
        options = {"fetch": lambda cve: self.record(), "enrich": lambda ids: {},
                   "exploitdb": lambda cve: NOT_FOUND, "metasploit": lambda cve: NOT_FOUND}
        with patch("goetia.eligos.utc_today", return_value=today):
            return request_handoff("cve-2099-0005", self.database, **{**options, **overrides})

    def intake(self) -> sqlite3.Row:
        with closing(sariel.connect(self.database)) as connection:
            [intake] = semjaza.intake_database(connection, "CVE-2099-0005")
            self.assertTrue(intake["accepted"], intake)
            return sariel.get_build(connection, intake["build_id"])

    def test_selected_cve_stays_eligible_however_long_the_build_waits(self) -> None:
        result = self.request(date(2098, 2, 1))
        self.assertTrue(result["handoff_id"].startswith("handoff:requested-"))
        selection = result["selection"]
        self.assertEqual((selection["status"], selection["eligible"]), ("inside", True))
        self.assertEqual(selection["selection_date"], "2098-02-01")
        self.assertEqual(selection["policy"]["window_days"], 90)
        build = self.intake()
        with closing(sariel.connect(self.database)) as connection:
            self.assertTrue(build["currency_checked"])
            # Grigori runs long after the selection date; the decision still stands.
            assessment = ramiel.gate(connection, build["build_id"], "muhammad")
            self.assertEqual(assessment["source"], ramiel.COLLECTOR_SOURCE)
            self.assertEqual(assessment["selection_date"], "2098-02-01")
            self.assertTrue(assessment["eligible"])
            self.assertNotIn("override", assessment)
            self.assertEqual(ramiel.apply_window(connection)["excluded"], [])

    def test_old_cve_is_not_published_without_a_recorded_override(self) -> None:
        result = self.request(date(2099, 1, 1))
        self.assertIsNone(result["handoff_id"])
        self.assertEqual((result["selection"]["status"], result["selection"]["eligible"]),
                         ("outside", False))
        with self.assertRaises(RequestError):
            self.request(date(2099, 1, 1), override=("muhammad", "<why>"))
        result = self.request(date(2099, 1, 1), override=("muhammad", OVERRIDE_REASON))
        self.assertIsNotNone(result["handoff_id"])
        self.assertEqual(result["selection"]["override"]["by"], "muhammad")
        self.assertEqual(result["selection"]["status"], "outside")
        build = self.intake()
        with closing(sariel.connect(self.database)) as connection:
            assessment = ramiel.gate(connection, build["build_id"], "muhammad")
            self.assertTrue(assessment["eligible"])
            self.assertEqual(assessment["collector_override"]["reason"], OVERRIDE_REASON)
            self.assertEqual(ramiel.latest(connection, build["build_id"])["source"],
                             ramiel.COLLECTOR_SOURCE)

    def test_selection_decisions_are_append_only(self) -> None:
        result = self.request(date(2098, 2, 1))
        with closing(sqlite3.connect(self.database)) as connection:
            decision = selection_decision(connection, result["handoff_id"])
            for statement in ("UPDATE selection_decisions SET eligible = 0",
                              "DELETE FROM selection_decisions"):
                with self.assertRaises(sqlite3.DatabaseError):
                    connection.execute(statement)
            self.assertEqual(selection_decision(connection, result["handoff_id"]), decision)

    def test_known_poc_blocks_handoff_and_bad_records_are_refused(self) -> None:
        verified = {"verified": True}
        result = self.request(date(2098, 2, 1), exploitdb=lambda cve: verified,
                              metasploit=lambda cve: verified)
        self.assertEqual((result["rejected"], result["handoff_id"]), (1, None))
        with self.assertRaises(RequestError):
            self.request(date(2098, 2, 1), fetch=lambda cve: self.record("REJECTED"))
        with self.assertRaises(RequestError):
            request_handoff("not-a-cve", self.database)
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(connection.execute("SELECT count(*) FROM handoffs").fetchone()[0], 0)


class IntakeDateFallbackTest(unittest.TestCase):
    """Handoffs with no Collector decision are assessed against the intake date."""

    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "leviathan.sqlite3"
        self.connection = sariel.connect(self.database)
        self.addCleanup(self.connection.close)
        self.ids = {}
        for cve, published in (("CVE-2099-0001", days_ago(10)),
                               ("CVE-2099-0002", days_ago(200)),
                               ("CVE-2099-0003", days_ago(300))):
            result = semjaza.intake_document(self.connection, handoff(published, cve), "test",
                                             check=False)
            self.ids[cve] = result["build_id"]

    def test_apply_window_excludes_and_logs(self) -> None:
        with self.connection:
            sariel.transition(self.connection, self.ids["CVE-2099-0003"], "excluded", "tester",
                              "already excluded before the window rule")
        summary = ramiel.apply_window(self.connection)
        self.assertEqual(summary["eligible"], 1)
        self.assertEqual([item["cve_id"] for item in summary["excluded"]], ["CVE-2099-0002"])
        self.assertEqual(summary["skipped"]["terminal"], 1)
        old = sariel.get_build(self.connection, self.ids["CVE-2099-0002"])
        self.assertEqual(old["state"], "excluded")
        last = sariel.events(self.connection, old["build_id"])[-1]
        self.assertEqual(last["reason"], "outside disclosure window")
        detail = json.loads(last["detail_json"])["eligibility"]
        self.assertEqual((detail["status"], detail["source"]), ("outside", ramiel.INTAKE_SOURCE))
        report = sariel.latest_output(self.connection, old["build_id"], "exception_report")
        self.assertEqual(report["reason"], "outside disclosure window")
        self.assertEqual(ramiel.apply_window(self.connection)["excluded"], [])

    def test_a_build_delay_does_not_change_eligibility(self) -> None:
        build_id = self.ids["CVE-2099-0002"]
        received = (datetime.now(UTC) - timedelta(days=150)).isoformat()
        with self.connection:
            self.connection.execute("UPDATE builds SET created_at = ? WHERE build_id = ?",
                                    (received, build_id))
        assessment = ramiel.gate(self.connection, build_id, "muhammad")
        self.assertEqual((assessment["status"], assessment["age_days"]), ("inside", 50))
        self.assertEqual(assessment["selection_date"], received[:10])

    def test_gate_refuses_old_cves_without_a_justified_override(self) -> None:
        old = self.ids["CVE-2099-0002"]
        with self.assertRaises(ramiel.EligibilityError):
            ramiel.gate(self.connection, old, "muhammad")
        with self.assertRaises(ValueError):
            ramiel.gate(self.connection, old, "muhammad", allow_old=True)
        with self.assertRaises(sariel.StateError):
            ramiel.gate(self.connection, old, "muhammad", True, "<why>")
        with self.assertRaises(ValueError):
            ramiel.gate(self.connection, old, "muhammad", reason="no flag given")
        assessment = ramiel.gate(self.connection, old, "muhammad", True, OVERRIDE_REASON)
        self.assertEqual(assessment["override"]["reason"], OVERRIDE_REASON)
        self.assertEqual(ramiel.latest(self.connection, old)["override"]["by"], "muhammad")
        self.assertEqual(ramiel.apply_window(self.connection)["skipped"]["override"], 1)
        self.assertEqual(sariel.get_build(self.connection, old)["state"], "received")
        inside = ramiel.gate(self.connection, self.ids["CVE-2099-0001"], "muhammad")
        self.assertNotIn("override", inside)

    def test_manifest_records_window_and_override(self) -> None:
        old = self.ids["CVE-2099-0002"]
        ramiel.gate(self.connection, old, "muhammad", True, OVERRIDE_REASON)
        recipe = json.loads((FIXTURES / "recipe.json").read_text())
        recipe["cve_id"] = "CVE-2099-0002"
        path = Path(self.database.parent) / "recipe.json"
        path.write_text(json.dumps(recipe))
        semjaza.plan_build(self.connection, old, path, "tester", simulate=True,
                           inventory={"tools": {}})
        semjaza.run_build(self.connection, old, SimulatedEngine(), "tester")
        manifest = penemue.latest_targets(self.connection, old)["vulnerable"]
        self.assertEqual(manifest["eligibility"]["window_days"], 90)
        self.assertEqual(manifest["eligibility"]["source"], ramiel.INTAKE_SOURCE)
        self.assertEqual(manifest["eligibility"]["override"]["reason"], OVERRIDE_REASON)

    def test_cli_check_only(self) -> None:
        old = self.ids["CVE-2099-0002"][:8]
        base = ["--database", str(self.database), "agent", old]
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            self.assertEqual(cli.main([*base, "--check-only"]), 1)
            self.assertIn("--allow-old", errors.getvalue())
            self.assertEqual(cli.main([*base, "--check-only", "--allow-old", "--reason",
                                       OVERRIDE_REASON]), 0)
        result = json.loads(output.getvalue())
        self.assertEqual(result["eligibility"]["override"]["by"], cli.getpass.getuser())


if __name__ == "__main__":
    unittest.main()
