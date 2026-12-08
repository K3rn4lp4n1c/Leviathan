"""Tests for metadata-only PoC screening and CLI review persistence."""

import csv
import io
import json
import sqlite3
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from goetia.amon import review_pending, screen_inventory
from goetia.__main__ import _initialize_database, main as cli_main
from tests.screening_fakes import WEAK_EXPLOITDB, offline
from goetia.marchosias import (
    EXPLOITDB_URL,
    METASPLOIT_METADATA_URL,
    MetadataCatalog,
    SourceMetadataError,
    _parse_exploitdb,
    _parse_metasploit,
)


class ScreeningTest(unittest.TestCase):
    def setUp(self) -> None:
        offline(self)

    def test_catalog_fetches_each_metadata_feed_once(self) -> None:
        exploitdb = (
            b"id,description,date_published,verified,codes,source_url,application_url\n"
            b"1,fixture,2020-01-01,1,CVE-2020-1234,source,application\n"
        )
        metasploit = json.dumps({
            "exploit/test": {
                "type": "exploit", "rank": "excellent",
                "references": [["CVE", "CVE-2020-1234"]],
            }
        }).encode()
        payloads = {EXPLOITDB_URL: exploitdb, METASPLOIT_METADATA_URL: metasploit}
        calls: list[str] = []

        def fetch(url: str) -> bytes:
            calls.append(url)
            return payloads[url]

        catalog = MetadataCatalog(fetch)
        catalog.exploitdb("CVE-2020-1234")
        catalog.exploitdb("CVE-2020-9999")
        catalog.metasploit("CVE-2020-1234")
        catalog.metasploit("CVE-2020-9999")
        self.assertEqual(calls, [EXPLOITDB_URL, METASPLOIT_METADATA_URL])

    def test_automatic_decision_matrix_persists_handoffs(self) -> None:
        with TemporaryDirectory() as directory:
            db = Path(directory) / "screening.sqlite3"
            with sqlite3.connect(db) as connection:
                connection.executescript(Path("scripts/schema.sql").read_text())
            records = [{
                "type": "cve", "inventory_status": "in_window", "record_id": cve_id,
                "cve_list_sha256": cve_id.encode().hex().ljust(64, "0"), "cve_list": {},
            } for cve_id in ("CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003")]
            signals = {
                "CVE-2020-0001": (True, True),
                "CVE-2020-0002": (False, False),
                "CVE-2020-0003": (True, False),
                "CVE-2020-0004": (None, False),
            }
            records.append({"type": "cve", "inventory_status": "in_window",
                            "record_id": "CVE-2020-0004", "cve_list_sha256": "d" * 64,
                            "cve_list": {}})
            inventory = ({"batch_id": "batch", "source": {}}, records, {})
            result = screen_inventory(
                inventory, db,
                exploitdb=lambda cve: (WEAK_EXPLOITDB if signals[cve][0] is None
                                       else {"verified": signals[cve][0]}),
                metasploit=lambda cve: {"verified": signals[cve][1]},
            )
            self.assertEqual(result, {"rejected": 2, "prepared": 1, "pending": 1, "errors": 0,
                                      "incomplete": 0})
            with sqlite3.connect(db) as connection:
                decisions = connection.execute(
                    "SELECT record_id, decision FROM screening_results ORDER BY record_id"
                ).fetchall()
                self.assertEqual(decisions, [
                    ("CVE-2020-0001", "rejected"),
                    ("CVE-2020-0002", "prepared"),
                    ("CVE-2020-0003", "rejected"),
                    ("CVE-2020-0004", "pending"),
                ])
                self.assertEqual(connection.execute("SELECT count(*) FROM handoffs").fetchone(), (0,))

    def test_changed_cve_content_creates_new_lineage_revision(self) -> None:
        with TemporaryDirectory() as directory:
            db = Path(directory) / "screening.sqlite3"
            with sqlite3.connect(db) as connection:
                connection.executescript(Path("scripts/schema.sql").read_text())

            def inventory(batch_id: str, source_hash: str, product: str) -> tuple:
                return ({"batch_id": batch_id, "source": {}}, [{
                    "type": "cve", "inventory_status": "in_window", "record_id": "CVE-2020-1234",
                    "cve_list_sha256": source_hash,
                    "cve_list": {"containers": {"cna": {
                        "affected": [{"product": product}],
                    }}},
                }], {})

            signals = {"verified": False}
            screen_inventory(
                inventory("batch-one", "a" * 64, "First Widget"), db,
                exploitdb=lambda _: signals, metasploit=lambda _: signals,
            )
            screen_inventory(
                inventory("batch-two", "b" * 64, "Second Widget"), db,
                exploitdb=lambda _: signals, metasploit=lambda _: signals,
            )
            with sqlite3.connect(db) as connection:
                self.assertEqual(
                    connection.execute(
                        "SELECT record_id, revision, sha256 FROM source_records "
                        "ORDER BY revision"
                    ).fetchall(),
                    [("CVE-2020-1234", 1, "a" * 64), ("CVE-2020-1234", 2, "b" * 64)],
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT batch_id, revision FROM screening_results ORDER BY batch_id"
                    ).fetchall(),
                    [("batch-one", 1), ("batch-two", 2)],
                )
                handoffs = connection.execute(
                    "SELECT handoff_id, source_sha256, payload FROM handoffs ORDER BY handoff_id"
                ).fetchall()
                self.assertEqual([row[1] for row in handoffs], ["a" * 64, "b" * 64])
                self.assertEqual(
                    [json.loads(row[2])["affected"][0]["product"] for row in handoffs],
                    ["First Widget", "Second Widget"],
                )

    def test_skip_review_is_recorded_without_handoff(self) -> None:
        with TemporaryDirectory() as directory:
            db = Path(directory) / "screening.sqlite3"
            with sqlite3.connect(db) as connection:
                connection.executescript(Path("scripts/schema.sql").read_text())
            inventory = ({"batch_id": "batch", "source": {}}, [{
                "type": "cve", "inventory_status": "in_window", "record_id": "CVE-2020-1234",
                "cve_list_sha256": "a" * 64, "cve_list": {},
            }], {})
            screen_inventory(
                inventory, db,
                exploitdb=lambda _: WEAK_EXPLOITDB,
                metasploit=lambda _: {"verified": False},
            )
            responses = iter(("skip", "reviewer", "insufficient evidence"))
            result = review_pending(db, input_fn=lambda _: next(responses), output_fn=lambda _: None)
            self.assertEqual(result, {"rejected": 0, "prepared": 0, "skipped": 1})
            with sqlite3.connect(db) as connection:
                self.assertEqual(connection.execute("SELECT decision FROM screening_results").fetchone(), ("skipped",))
                self.assertEqual(connection.execute("SELECT count(*) FROM handoffs").fetchone(), (0,))

    def test_screen_cli_returns_blocked_status_for_pending_batch(self) -> None:
        with TemporaryDirectory() as directory:
            db = Path(directory) / "screening.sqlite3"
            inventory = ({"batch_id": "batch", "source": {}}, [{
                "type": "cve", "inventory_status": "in_window", "record_id": "CVE-2020-1234",
                "cve_list_sha256": "a" * 64, "cve_list": {},
            }], {})
            def deterministic_screen(batch, database):
                return screen_inventory(
                    batch,
                    database,
                    exploitdb=lambda _: WEAK_EXPLOITDB,
                    metasploit=lambda _: {"verified": False},
                )

            output = io.StringIO()
            with (
                patch("goetia.__main__.load_inventory", return_value=inventory),
                patch("goetia.__main__.screen_inventory", side_effect=deterministic_screen),
                redirect_stdout(output),
            ):
                status = cli_main(["--screen", "--database", str(db)])
            self.assertEqual(status, 2)
            self.assertEqual(json.loads(output.getvalue())["pending"], 1)
            output = io.StringIO()
            with (
                patch("goetia.__main__.load_inventory", return_value=inventory),
                patch("goetia.__main__.screen_inventory", side_effect=deterministic_screen),
                redirect_stdout(output),
            ):
                status = cli_main(["--screen", "--database", str(db)])
            self.assertEqual(status, 2)
            self.assertEqual(json.loads(output.getvalue())["pending"], 1)

    def test_unexpected_metadata_shapes_raise(self) -> None:
        with self.assertRaises(SourceMetadataError):
            _parse_exploitdb(b"id,verified\n1,1\n")
        with self.assertRaises(SourceMetadataError):
            _parse_metasploit(json.dumps({"exploit/test": {"rank": "excellent"}}).encode())

    def test_sources_parse_metadata_only(self) -> None:
        stream = io.StringIO()
        writer = csv.DictWriter(stream, fieldnames=(
            "id", "file", "description", "date_published", "author", "type",
            "platform", "port", "date_added", "date_updated", "verified", "codes",
            "tags", "aliases", "screenshot_url", "application_url", "source_url",
        ))
        writer.writeheader()
        writer.writerow({"id": "1", "verified": "1", "codes": "CVE-2020-1234"})
        edb = _parse_exploitdb(stream.getvalue().encode())
        msf = _parse_metasploit(json.dumps({
            "exploit/test": {
                "type": "exploit", "rank": 600,
                "references": ["CVE-2020-1234"],
            }
        }).encode())
        self.assertTrue(edb["CVE-2020-1234"]["verified"])
        self.assertTrue(msf["CVE-2020-1234"]["verified"])

    def test_one_strong_signal_rejects_without_agreement(self) -> None:
        with TemporaryDirectory() as directory:
            db = Path(directory) / "screening.sqlite3"
            with sqlite3.connect(db) as connection:
                connection.executescript(Path("scripts/schema.sql").read_text())
            inventory = ({"batch_id": "batch", "source": {}}, [{
                "type": "cve", "inventory_status": "in_window", "record_id": "CVE-2020-1234",
                "cve_list_sha256": "a" * 64, "cve_list": {},
            }], {})
            result = screen_inventory(
                inventory, db,
                exploitdb=lambda _: {"source": "exploitdb", "verified": True, "matches": []},
                metasploit=lambda _: {"source": "metasploit", "verified": False, "matches": []},
            )
            self.assertEqual(result["rejected"], 1)
            with sqlite3.connect(db) as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM handoffs").fetchone(), (0,))
                sources = {row[0] for row in connection.execute(
                    "SELECT source FROM screening_checks")}
                self.assertEqual(len(sources), 8)

    def test_weak_signal_blocks_until_review(self) -> None:
        with TemporaryDirectory() as directory:
            db = Path(directory) / "screening.sqlite3"
            with sqlite3.connect(db) as connection:
                connection.executescript(Path("scripts/schema.sql").read_text())
            inventory = ({"batch_id": "batch", "source": {}}, [{
                "type": "cve", "inventory_status": "in_window", "record_id": "CVE-2020-1234",
                "cve_list_sha256": "a" * 64, "cve_list": {},
            }], {})
            result = screen_inventory(
                inventory, db,
                exploitdb=lambda _: WEAK_EXPLOITDB,
                metasploit=lambda _: {"source": "metasploit", "verified": False, "matches": []},
            )
            self.assertEqual(result, {"rejected": 0, "prepared": 0, "pending": 1, "errors": 0,
                                      "incomplete": 0})
            responses = iter(("prepare", "reviewer", "source mismatch"))
            self.assertEqual(
                review_pending(db, input_fn=lambda _: next(responses), output_fn=lambda _: None),
                {"rejected": 0, "prepared": 1, "skipped": 0},
            )
            with sqlite3.connect(db) as connection:
                self.assertEqual(connection.execute("SELECT decision FROM screening_results").fetchone(), ("prepared",))
                self.assertEqual(connection.execute("SELECT count(*) FROM review_events").fetchone(), (1,))
                self.assertEqual(connection.execute("SELECT count(*) FROM handoffs").fetchone(), (1,))

    def test_source_failures_are_persisted_and_block_batch(self) -> None:
        with TemporaryDirectory() as directory:
            db = Path(directory) / "screening.sqlite3"
            with sqlite3.connect(db) as connection:
                connection.executescript(Path("scripts/schema.sql").read_text())
            inventory = ({"batch_id": "batch", "source": {}}, [{
                "type": "cve", "inventory_status": "in_window", "record_id": "CVE-2020-1234",
                "cve_list_sha256": "a" * 64, "cve_list": {},
            }], {})

            def fail(_: str) -> dict:
                raise SourceMetadataError("feed unavailable")

            result = screen_inventory(inventory, db, exploitdb=fail,
                                      metasploit=lambda _: {"verified": False})
            self.assertEqual(result["errors"], 1)
            with sqlite3.connect(db) as connection:
                self.assertEqual(connection.execute("SELECT decision FROM screening_results").fetchone(), ("error",))
                self.assertEqual(connection.execute("SELECT source, error FROM screening_errors").fetchone(), ("exploitdb", "feed unavailable"))
                self.assertEqual(connection.execute("SELECT count(*) FROM handoffs").fetchone(), (0,))

    def test_completed_review_is_not_rescreened(self) -> None:
        with TemporaryDirectory() as directory:
            db = Path(directory) / "screening.sqlite3"
            with sqlite3.connect(db) as connection:
                connection.executescript(Path("scripts/schema.sql").read_text())
            inventory = ({"batch_id": "batch", "source": {}}, [{
                "type": "cve", "inventory_status": "in_window", "record_id": "CVE-2020-1234",
                "cve_list_sha256": "a" * 64, "cve_list": {},
            }], {})
            screen_inventory(inventory, db,
                             exploitdb=lambda _: WEAK_EXPLOITDB,
                             metasploit=lambda _: {"verified": False})
            responses = iter(("reject", "reviewer", "confirmed"))
            review_pending(db, input_fn=lambda _: next(responses), output_fn=lambda _: None)
            def should_not_run(_: str) -> dict:
                raise AssertionError("completed screening was re-run")
            screen_inventory(inventory, db, exploitdb=should_not_run,
                             metasploit=should_not_run)
            with sqlite3.connect(db) as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM review_events").fetchone(), (1,))

    def test_pending_item_blocks_other_handoffs_and_payload_is_complete(self) -> None:
        with TemporaryDirectory() as directory:
            db = Path(directory) / "screening.sqlite3"
            with sqlite3.connect(db) as connection:
                connection.executescript(Path("scripts/schema.sql").read_text())
            records = [
                {
                    "type": "cve", "inventory_status": "in_window", "record_id": "CVE-2020-0001",
                    "cve_list_sha256": "a" * 64,
                    "cve_list": {
                        "cveMetadata": {"cveId": "CVE-2020-0001", "datePublished": "2020-01-01"},
                        "containers": {"cna": {
                            "affected": [{"vendor": "Acme", "product": "Widget",
                                           "versions": [{"version": "1.2"}], "platforms": ["linux"]}],
                            "descriptions": [{"lang": "en", "value": "A test issue."}],
                            "references": [{"url": "https://example.test/advisory", "tags": ["advisory"]}],
                        }},
                    },
                },
                {
                    "type": "cve", "inventory_status": "in_window", "record_id": "CVE-2020-0002",
                    "cve_list_sha256": "b" * 64, "cve_list": {},
                },
            ]
            inventory = ({"batch_id": "batch", "source": {}}, records, {})
            result = screen_inventory(
                inventory,
                db,
                exploitdb=lambda cve: WEAK_EXPLOITDB if cve.endswith("2") else {"verified": False},
                metasploit=lambda _: {"verified": False},
            )
            self.assertEqual(result["prepared"], 1)
            self.assertEqual(result["pending"], 1)
            with sqlite3.connect(db) as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM handoffs").fetchone(), (0,))
            rerun = screen_inventory(
                inventory,
                db,
                exploitdb=lambda _: self.fail("pending CVE was re-screened"),
                metasploit=lambda _: self.fail("pending CVE was re-screened"),
            )
            self.assertEqual(rerun["pending"], 1)
            responses = iter(("reject", "reviewer", "confirmed"))
            review_pending(db, input_fn=lambda _: next(responses), output_fn=lambda _: None)
            with sqlite3.connect(db) as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM handoffs").fetchone(), (1,))
                payload = json.loads(connection.execute("SELECT payload FROM handoffs").fetchone()[0])
                self.assertEqual(payload["affected"][0]["product"], "Widget")
                self.assertEqual(payload["platforms"], ["linux"])
                self.assertEqual(payload["advisories"][0]["url"], "https://example.test/advisory")

    def test_cli_database_migration_allows_new_decisions(self) -> None:
        with TemporaryDirectory() as directory:
            db = Path(directory) / "old.sqlite3"
            with sqlite3.connect(db) as connection:
                connection.executescript("""
                    CREATE TABLE source_records (
                        record_id TEXT NOT NULL, revision INTEGER NOT NULL,
                        sha256 TEXT NOT NULL, PRIMARY KEY (record_id, revision),
                        UNIQUE (record_id, revision, sha256)
                    );
                    CREATE TABLE screening_results (
                        screening_id TEXT PRIMARY KEY, batch_id TEXT NOT NULL,
                        record_id TEXT NOT NULL, checked_at TEXT NOT NULL,
                        exploitdb_json TEXT NOT NULL, metasploit_json TEXT NOT NULL,
                        decision TEXT NOT NULL CHECK (decision IN ('rejected', 'prepared', 'pending')),
                        UNIQUE (batch_id, record_id)
                    );
                """)
            _initialize_database(db)
            with sqlite3.connect(db) as connection:
                connection.execute(
                    "INSERT INTO screening_results "
                    "(screening_id, batch_id, record_id, checked_at, exploitdb_json, "
                    "metasploit_json, decision) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    ("one", "batch", "CVE-1", "now", "{}", "{}", "error"),
                )
                connection.execute(
                    "INSERT INTO screening_results "
                    "(screening_id, batch_id, record_id, checked_at, exploitdb_json, "
                    "metasploit_json, decision) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    ("two", "batch", "CVE-2", "now", "{}", "{}", "skipped"),
                )
                self.assertEqual(connection.execute("SELECT count(*) FROM screening_results").fetchone(), (2,))

