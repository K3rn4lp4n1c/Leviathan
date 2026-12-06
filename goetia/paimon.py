"""Apply the inventory window and write source observations to an archive."""

import os
import sys
import json
from pathlib import Path
from zipfile import BadZipFile
from datetime import UTC, datetime, timedelta
from collections.abc import Generator
from tempfile import TemporaryDirectory
from contextlib import contextmanager, redirect_stdout

from goetia.andras import download_snapshot
from goetia.dantalion import paced_nvd_enrichment
from goetia.astaroth import ArchiveError, collect, read_batch


PASSWORD_KEY = "GOETIA_ARCHIVE_PASSWORD"
ACTIVE_WINDOW = 7 # days


def read_password(path_str: str = ".env") -> str:
    """Read a literal password from .env without third-party dependencies or shell commands."""
    path: Path = Path(path_str)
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


@contextmanager
def suppress_stdout(condition: bool) -> Generator[None, None, None]:
    if condition:
        with open(os.devnull, "w") as f, redirect_stdout(f):
            yield
    else:
        yield

def main(args: dict[str, str], verbose: bool = True) -> list[dict]:
    
    end = datetime.now(UTC)
    expiry = end - timedelta(days=ACTIVE_WINDOW)

    try:
        with suppress_stdout(verbose):
            password = read_password()
            # Validate archive access before making a large network transfer.
            archive_dir: Path = Path(args["archive_dir"])
            archive_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            files = (f for f in archive_dir.iterdir() if f.is_file())
            latest_file = max(files, key=lambda f: f.stat().st_mtime, default=None)
            if latest_file is None or latest_file.stat().st_mtime < expiry.timestamp():
                with TemporaryDirectory() as temporary:
                    snapshot: Path | None = Path(args["snapshot"]) if args.get("snapshot") else None
                    commit = None
                    retrieved_at = None
                    if snapshot is None:
                        snapshot = Path(temporary) / "cvelist.zip"
                        commit = download_snapshot(snapshot)
                        retrieved_at = datetime.now(UTC)
                    summary = collect(snapshot, archive_dir, password,
                        end=end, commit=commit, retrieved_at=retrieved_at, enrich=paced_nvd_enrichment())
                    return [summary]
            else:
                records = read_batch(latest_file, password)
                if len(records) < 2:
                    raise ValueError(f"Archive {latest_file} contains too few records")
                return records
    except (ArchiveError, BadZipFile, KeyError, OSError, ValueError) as exc:
        print(f"Goetia: {exc}", file=sys.stderr)
        return []
    except Exception as e:
        print(f"Goetia: {e}", file=sys.stderr)
        return []