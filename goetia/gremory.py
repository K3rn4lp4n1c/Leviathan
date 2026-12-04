"""Run the offline review and lineage demo with built-in fictional records."""

from collections import Counter
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory


FIXTURES = (
    ("DEMO-001", "Amber Widget", (True, True)),
    ("DEMO-002", "Cedar Widget", (True, False)),
    ("DEMO-003", "Indigo Widget", (False, False)),
)
VERDICTS = ("reject", "prepare", "skip")


class ReviewPending(Exception):
    """The demonstration received no verdict for a required review."""


def encode(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def review(fixture, read, report):
    fixture_id = fixture["record_id"]
    signal_a, signal_b = fixture["mock_signals"]
    report(f"Review {fixture_id} ({fixture['product']})")
    report(f"Mock source A: {signal_a}. Mock source B: {signal_b}.")
    try:
        while True:
            verdict = read("Verdict [reject / prepare / skip]: ").strip().lower()
            if verdict in VERDICTS:
                break
            report("Enter reject, prepare, or skip.")
        reviewer = ""
        while not reviewer:
            reviewer = read("Reviewer ID: ").strip()
        rationale = ""
        while not rationale:
            rationale = read("Rationale: ").strip()
    except (EOFError, KeyboardInterrupt) as exc:
        raise ReviewPending(f"Review pending for {fixture_id}") from exc
    return verdict, {"reviewer": reviewer, "rationale": rationale}


def run_demo(directory: Path, *, read=input, report=print):
    """Evaluate fixed fixtures and publish results only after review finishes."""
    entries = []
    for fixture_id, product, signals in FIXTURES:
        fixture = {
            "synthetic": True,
            "record_id": fixture_id,
            "revision": 1,
            "product": product,
            "mock_signals": signals,
        }
        if signals[0] != signals[1]:
            verdict, decision = review(fixture, read, report)
        else:
            verdict = "reject" if signals[0] else "prepare"
            decision = None
        full_record = {**fixture, "verdict": verdict, "review": decision}
        entry = encode(full_record)
        entries.append((full_record, entry, sha256(entry.encode()).hexdigest()))

    counts = Counter({"reject": 0, "prepare": 0, "skip": 0})
    registry = {"schema_version": 1, "synthetic": True, "artifacts": {}}
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / "fixtures.jsonl").open("x", encoding="utf-8") as stream:
        for _, serialized, _ in entries:
            stream.write(serialized + "\n")
    with closing(sqlite3.connect(directory / "demo.sqlite3")) as connection:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript("""
            CREATE TABLE source_records (
                record_id TEXT PRIMARY KEY,
                revision INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                UNIQUE(record_id, revision, sha256)
            );
            CREATE TABLE demo_handoffs (
                handoff_id TEXT PRIMARY KEY,
                record_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                source_sha256 TEXT NOT NULL,
                payload TEXT NOT NULL,
                FOREIGN KEY(record_id, revision, source_sha256)
                    REFERENCES source_records(record_id, revision, sha256)
            );
        """)
        with connection:
            for line, (record, _, digest) in enumerate(entries, start=1):
                fixture_id, revision = record["record_id"], record["revision"]
                source_id = f"{fixture_id}:r{revision}"
                verdict = record["verdict"]
                counts[verdict] += 1
                registry["artifacts"][source_id] = {
                    "type": "fixture", "path": "fixtures.jsonl", "line": line, "sha256": digest,
                }
                connection.execute(
                    "INSERT INTO source_records VALUES (?, ?, ?)",
                    (fixture_id, revision, digest),
                )
                if verdict != "prepare":
                    continue
                handoff_id = f"demo-handoff:{source_id}"
                payload = {
                    "synthetic": True,
                    "record_id": fixture_id,
                    "product": record["product"],
                }
                connection.execute(
                    "INSERT INTO demo_handoffs VALUES (?, ?, ?, ?, ?)",
                    (handoff_id, fixture_id, revision, digest, encode(payload)),
                )
                registry["artifacts"][handoff_id] = {
                    "type": "demo_handoff", "source": source_id, "database": "demo.sqlite3",
                }
    staged = directory / ".registry.json.tmp"
    with staged.open("x", encoding="utf-8") as stream:
        stream.write(encode(registry) + "\n")
    staged.replace(directory / "registry.json")
    return {"rejected": counts["reject"], "prepared": counts["prepare"], "skipped": counts["skip"]}


def main():
    with TemporaryDirectory(prefix="goetia-demo-") as destination:
        try:
            counts = run_demo(Path(destination))
        except ReviewPending as exc:
            print(exc, file=sys.stderr)
            return 2
        print(encode(counts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
