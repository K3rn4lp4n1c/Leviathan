"""Run the Goetia advisory inventory from the repository root."""

import argparse
from datetime import UTC, datetime
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from zipfile import BadZipFile

from .abaddon import ArchiveError
from .astaroth import fetch_nvd_batch
from .azazel import download_snapshot
from .belial import collect, paced

PASSWORD_KEY = "GOETIA_ARCHIVE_PASSWORD"


def read_password(path):
    """Read a literal password from .env without sourcing shell commands."""
    if not path.is_file():
        raise ValueError(f"Set {PASSWORD_KEY} in {path}")
    values = []
    for line in path.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition("=")
        if separator and key.strip() == PASSWORD_KEY:
            value = value.strip()
            if len(value) >= 2 and value[0] in ("'", '"') and value[-1] == value[0]:
                value = value[1:-1]
            values.append(value)
    if len(values) != 1 or not values[0]:
        raise ValueError(f"Set exactly one nonempty {PASSWORD_KEY} in {path}")
    return values[0]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, help="Read an existing CVE List v5 ZIP")
    parser.add_argument("--archive-dir", type=Path, default=Path("archives"))
    args = parser.parse_args(argv)
    end = datetime.now(UTC)

    try:
        password = read_password(Path(".env"))
        # Validate archive access before making a large network transfer.
        args.archive_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        with TemporaryDirectory() as temporary:
            with TemporaryDirectory(dir=args.archive_dir):
                pass
            snapshot = args.snapshot
            commit = None
            retrieved_at = None
            if snapshot is None:
                snapshot = Path(temporary) / "cvelist.zip"
                commit = download_snapshot(snapshot)
                retrieved_at = datetime.now(UTC)
            summary = collect(
                snapshot, args.archive_dir, password,
                end=end, commit=commit, retrieved_at=retrieved_at, enrich=paced(fetch_nvd_batch),
            )
    except (ArchiveError, BadZipFile, KeyError, OSError, ValueError) as exc:
        print(f"Goetia: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(summary, sort_keys=True))
    return 2 if summary["nvd_errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
