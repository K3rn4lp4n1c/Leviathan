"""Run the Goetia advisory inventory from the repository root.

If the registry disagrees with the archived batches, run
``python -m goetia --reindex`` with the same archive directory.
"""

import argparse
import getpass
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from goetia import main as load_inventory
from goetia.amon import rescreen, review_pending, screen_inventory
from goetia.astaroth import ArchiveError
from goetia.paimon import read_password
from goetia.vassago import RequestError, request_handoff
from goetia.vepar import (
    discover_batches,
    load_registry,
    registry_lock,
    save_registry,
)


def _initialize_database(database: Path) -> None:
    """Create the screening schema and migrate databases from older versions."""
    schema = Path(__file__).resolve().parent.parent / "scripts" / "schema.sql"
    with closing(sqlite3.connect(database)) as connection:
        with connection:
            connection.executescript(schema.read_text(encoding="utf-8"))
            source_columns = {
                row[1] for row in connection.execute("PRAGMA table_info(source_records)")
            }
            if "record_json" not in source_columns:
                connection.execute("ALTER TABLE source_records ADD COLUMN record_json TEXT")
        screening_sql = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' "
            "AND name = 'screening_results'"
        ).fetchone()[0]
        screening_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(screening_results)")
        }
        if (
            "'skipped'" in screening_sql
            and "'error'" in screening_sql
            and "'incomplete'" in screening_sql
            and "revision" in screening_columns
        ):
            return
        connection.execute("PRAGMA foreign_keys = OFF")
        connection.execute("DROP TABLE IF EXISTS screening_results_new")
        connection.execute(
            "CREATE TABLE screening_results_new ("
            "screening_id TEXT NOT NULL PRIMARY KEY, batch_id TEXT NOT NULL, "
            "record_id TEXT NOT NULL, checked_at TEXT NOT NULL, "
            "revision INTEGER NOT NULL DEFAULT 1, "
            "exploitdb_json TEXT NOT NULL, metasploit_json TEXT NOT NULL, "
            "decision TEXT NOT NULL CHECK (decision IN "
            "('rejected', 'prepared', 'pending', 'skipped', 'error', 'incomplete')), "
            "UNIQUE (batch_id, record_id))"
        )
        revision_expression = "revision" if "revision" in screening_columns else "1"
        connection.execute(
            "INSERT INTO screening_results_new "
            "(screening_id, batch_id, record_id, checked_at, revision, exploitdb_json, "
            "metasploit_json, decision) "
            "SELECT screening_id, batch_id, record_id, checked_at, "
            f"{revision_expression}, exploitdb_json, metasploit_json, decision "
            "FROM screening_results"
        )
        connection.execute("DROP TABLE screening_results")
        connection.execute("ALTER TABLE screening_results_new RENAME TO screening_results")
        connection.execute("PRAGMA foreign_keys = ON")
        connection.commit()


def main(argv: list[str] | None = None) -> int:
    """Print a batch preview and return the inventory's exit status."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", help="Collect from a local CVE List v5 ZIP")
    action = parser.add_mutually_exclusive_group()
    action.add_argument(
        "--list-batches", action="store_true", help="Show the archive registry"
    )
    action.add_argument(
        "--reindex", action="store_true", help="Rebuild the registry from archives"
    )
    action.add_argument("--screen", action="store_true", help="Screen the active batch metadata")
    action.add_argument("--review", action="store_true", help="Resolve pending screening reviews")
    action.add_argument("--rescreen", action="store_true",
                        help="Apply the current screening rules to prepared, error, "
                             "and incomplete records")
    parser.add_argument("--dry-run", action="store_true",
                        help="With --rescreen, report what would change without writing")
    parser.add_argument("--include-reviewed", action="store_true",
                        help="With --rescreen, also re-screen records a person reviewed")
    action.add_argument("--handoff", metavar="CVE_ID",
                        help="Fetch, screen, and hand off one named CVE")
    parser.add_argument("--allow-old", action="store_true",
                        help="With --handoff, publish a CVE outside the disclosure window "
                             "(needs --reason; recorded with your user name)")
    parser.add_argument("--reason", help="Written justification for --allow-old")
    parser.add_argument("--archive-dir", type=str, default="archives")
    parser.add_argument("--database", default="leviathan.sqlite3")
    args = parser.parse_args(argv)
    directory = Path(args.archive_dir)
    database = Path(args.database)
    if args.rescreen:
        try:
            _initialize_database(database)
            result = rescreen(database, dry_run=args.dry_run,
                              include_reviewed=args.include_reviewed)
        except (OSError, sqlite3.Error, ValueError) as exc:
            print(f"Goetia: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    if (args.allow_old or args.reason) and not args.handoff:
        print("Goetia: --allow-old and --reason are used only with --handoff", file=sys.stderr)
        return 1
    if args.allow_old != bool(args.reason):
        print("Goetia: --allow-old needs --reason with a written justification",
              file=sys.stderr)
        return 1
    if args.handoff:
        try:
            database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            database.touch(mode=0o600, exist_ok=True)
            _initialize_database(database)
            override = (getpass.getuser(), args.reason) if args.allow_old else None
            result = request_handoff(args.handoff, database, override=override)
        except (RequestError, OSError, sqlite3.Error, ValueError) as exc:
            print(f"Goetia: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(result, sort_keys=True))
        return 0 if result["handoff_id"] else 2
    if args.screen or args.review:
        try:
            database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            database.touch(mode=0o600, exist_ok=True)
            _initialize_database(database)
            if args.review:
                result = review_pending(database)
            else:
                inventory = load_inventory(
                    {"archive_dir": args.archive_dir, "snapshot": args.snapshot},
                    verbose=True,
                )
                if inventory is None:
                    return 1
                result = screen_inventory(inventory, database)
            print(json.dumps(result, sort_keys=True))
            return 2 if result.get("pending", 0) or result.get("errors", 0) else 0
        except Exception as exc:
            print(f"Goetia: {exc}", file=sys.stderr)
            return 1
    if args.list_batches or args.reindex:
        try:
            if args.reindex:
                with registry_lock(directory):
                    batches = {}
                    discover_batches(directory, batches, read_password())
                    save_registry(directory, batches)
            else:
                batches = load_registry(directory)
        except (ArchiveError, KeyError, OSError, TypeError, ValueError) as exc:
            print(f"Goetia: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(batches, indent=2, sort_keys=True))
        return 0

    inventory = load_inventory(
        {"archive_dir": args.archive_dir, "snapshot": args.snapshot},
        verbose=True,
    )
    if inventory is None:
        return 1

    header, records, summary = inventory
    if len(records) > 1:
        print("Showing the first CVE record.", file=sys.stderr)
        records = records[:1]
    print(json.dumps([header, records, summary], sort_keys=True, indent=2))
    return 2 if summary["counts"].get("nvd_errors", 0) else 0


if __name__ == "__main__":
    raise SystemExit(main())
