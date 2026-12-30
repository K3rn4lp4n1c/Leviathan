"""Tests for the shared, versioned CVE handoff contract."""

import copy
import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from goetia.amon import screen_inventory
from tests.screening_fakes import offline
from mephisto import HandoffRejected, check_currency, validate_handoff

FIXTURE = Path("tests/fixtures/grigori/handoff.json")


def fixture_handoff() -> dict:
    return json.loads(FIXTURE.read_text())


class ValidateHandoffTest(unittest.TestCase):
    def assertRejected(self, payload: object, kind: str) -> HandoffRejected:
        with self.assertRaises(HandoffRejected) as caught:
            validate_handoff(payload)
        self.assertEqual(caught.exception.kind, kind)
        return caught.exception

    def test_fixture_is_valid(self) -> None:
        handoff = validate_handoff(fixture_handoff())
        self.assertEqual(handoff.cve_id, "CVE-2099-0001")
        self.assertEqual(handoff.revision, 1)
        self.assertEqual(len(handoff.content_sha256), 64)

    def test_missing_or_unknown_version_is_unsupported(self) -> None:
        payload = fixture_handoff()
        del payload["schema_version"]
        self.assertRejected(payload, "unsupported")
        payload["schema_version"] = "99"
        self.assertRejected(payload, "unsupported")

    def test_unknown_fields_are_refused(self) -> None:
        payload = fixture_handoff()
        payload["poc_screen"] = {"exploitdb": "evidence"}
        error = self.assertRejected(payload, "malformed")
        self.assertIn("poc_screen", error.reason)

    def test_structural_errors_are_malformed(self) -> None:
        cases = [
            ("record_id", "not-a-cve"),
            ("revision", 0),
            ("revision", True),
            ("source_sha256", "ABC"),
            ("affected", []),
            ("affected", [{"vendor": "x"}]),
            ("references", [{"name": "no url"}]),
        ]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                payload = fixture_handoff()
                payload[field] = value
                self.assertRejected(payload, "malformed")
        payload = fixture_handoff()
        payload["cve"]["id"] = "CVE-2099-9999"
        self.assertRejected(payload, "malformed")
        self.assertRejected([], "malformed")

    def test_rejected_cve_is_withdrawn(self) -> None:
        payload = fixture_handoff()
        payload["cve"]["state"] = "REJECTED"
        self.assertRejected(payload, "withdrawn")


class CurrencyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = TemporaryDirectory()
        self.db = sqlite3.connect(Path(self.directory.name) / "db.sqlite3")
        self.db.executescript(Path("scripts/schema.sql").read_text())
        self.handoff = validate_handoff(fixture_handoff())

    def tearDown(self) -> None:
        self.db.close()
        self.directory.cleanup()

    def add_revision(self, revision: int, sha: str) -> None:
        self.db.execute("INSERT INTO source_records (record_id, revision, sha256) VALUES (?, ?, ?)",
                        ("CVE-2099-0001", revision, sha))

    def test_current_handoff_passes(self) -> None:
        self.add_revision(1, "a" * 64)
        check_currency(self.handoff, self.db)

    def test_unknown_source_is_stale(self) -> None:
        with self.assertRaises(HandoffRejected) as caught:
            check_currency(self.handoff, self.db)
        self.assertEqual(caught.exception.kind, "stale")

    def test_superseded_source_is_stale(self) -> None:
        self.add_revision(1, "a" * 64)
        self.add_revision(2, "b" * 64)
        with self.assertRaises(HandoffRejected) as caught:
            check_currency(self.handoff, self.db)
        self.assertEqual(caught.exception.kind, "stale")
        self.assertIn("revision 2", caught.exception.reason)

    def test_tombstone_is_withdrawn(self) -> None:
        self.add_revision(1, "a" * 64)
        self.db.execute("INSERT INTO handoff_tombstones VALUES (?, ?, ?, ?)",
                        (self.handoff.handoff_id, "advisory retracted", "reviewer", "2099-01-03"))
        with self.assertRaises(HandoffRejected) as caught:
            check_currency(self.handoff, self.db)
        self.assertEqual(caught.exception.kind, "withdrawn")


class GoetiaConformanceTest(unittest.TestCase):
    def setUp(self) -> None:
        offline(self)

    def test_goetia_publishes_conforming_handoffs(self) -> None:
        with TemporaryDirectory() as directory:
            db = Path(directory) / "screening.sqlite3"
            with closing(sqlite3.connect(db)) as connection:
                connection.executescript(Path("scripts/schema.sql").read_text())
            record = {
                "type": "cve", "inventory_status": "in_window", "record_id": "CVE-2020-0001",
                "cve_list_sha256": "a" * 64,
                "cve_list": {
                    "cveMetadata": {"cveId": "CVE-2020-0001", "state": "PUBLISHED"},
                    "containers": {"cna": {
                        "affected": [{"vendor": "Acme", "product": "Widget",
                                      "versions": [{"version": "1.2"}]}],
                        "descriptions": [{"lang": "en", "value": "A test issue."}],
                        "references": [{"url": "https://example.test/a", "tags": ["patch"]}],
                    }},
                },
            }
            screen_inventory(({"batch_id": "batch", "source": {}}, [copy.deepcopy(record)], {}), db,
                             exploitdb=lambda _: {"verified": False},
                             metasploit=lambda _: {"verified": False})
            with closing(sqlite3.connect(db)) as connection:
                handoff_id, payload = connection.execute(
                    "SELECT handoff_id, payload FROM handoffs").fetchone()
                handoff = validate_handoff(json.loads(payload))
                check_currency(handoff, connection)
            self.assertEqual(handoff.handoff_id, handoff_id)
            self.assertEqual(handoff.schema_version, "1")


if __name__ == "__main__":
    unittest.main()
