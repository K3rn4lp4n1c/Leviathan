"""Exercise the offline fixture review, SQLite and registry together."""

from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from Goetia.gremory import ReviewPending, run_demo


class DemoTest(unittest.TestCase):
    def test_all_verdicts_and_lineage(self):
        for verdict, expected in {
            "prepare": {"rejected": 1, "prepared": 2, "skipped": 0},
            "reject": {"rejected": 2, "prepared": 1, "skipped": 0},
            "skip": {"rejected": 1, "prepared": 1, "skipped": 1},
        }.items():
            with self.subTest(verdict=verdict), TemporaryDirectory() as work:
                path = Path(work)
                responses = iter(["invalid", verdict, "reviewer-one", "Fixture verdict"])
                prompts = []
                result = run_demo(path, read=lambda _: next(responses), report=prompts.append)
                self.assertEqual(result, expected)
                self.assertIn("Enter reject, prepare, or skip.", prompts)
                lines = (path / "fixtures.jsonl").read_bytes().splitlines()
                records = [json.loads(line) for line in lines]
                self.assertEqual(records[1]["verdict"], verdict)
                self.assertEqual(records[1]["review"]["reviewer"], "reviewer-one")
                registry = json.loads((path / "registry.json").read_bytes())
                with sqlite3.connect(path / "demo.sqlite3") as db:
                    db.execute("PRAGMA foreign_keys = ON")
                    rows = db.execute(
                        "SELECT handoff_id, record_id, revision, source_sha256, payload "
                        "FROM demo_handoffs"
                    ).fetchall()
                    self.assertEqual(len(rows), expected["prepared"])
                    self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
                    with self.assertRaises(sqlite3.IntegrityError):
                        db.execute(
                            "INSERT INTO demo_handoffs VALUES (?, ?, ?, ?, ?)",
                            ("unlinked", "unknown", 1, "invalid", "{}"),
                        )
                for row_id, source_id, revision, digest, payload in rows:
                    self.assertTrue(json.loads(payload)["synthetic"])
                    source_key = registry["artifacts"][row_id]["source"]
                    self.assertEqual(source_key, f"{source_id}:r{revision}")
                    source = registry["artifacts"][source_key]
                    self.assertEqual(digest, source["sha256"])
                    self.assertEqual(digest, sha256(lines[source["line"] - 1]).hexdigest())

    def test_eof_leaves_no_completed_outputs(self):
        def eof(_):
            raise EOFError

        with TemporaryDirectory() as work:
            path = Path(work)
            with self.assertRaisesRegex(ReviewPending, "DEMO-002"):
                run_demo(path, read=eof, report=lambda _: None)
            self.assertEqual(list(path.iterdir()), [])
