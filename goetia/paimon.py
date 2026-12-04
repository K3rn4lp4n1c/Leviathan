"""Load an existing inventory batch or collect and open a fresh batch."""

import os
import sys
from collections.abc import Generator
from contextlib import contextmanager, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from goetia.andras import download_snapshot
from goetia.astaroth import collect, read_batch
from goetia.dantalion import paced_nvd_enrichment


PASSWORD_KEY = "GOETIA_ARCHIVE_PASSWORD"
ACTIVE_WINDOW = 7  # days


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


def main(
    args: dict[str, str | None], verbose: bool = True
) -> tuple[dict, list[dict], dict] | None:
    """Return the inventory header, CVE rows, and summary, or None on error."""
    end = datetime.now(UTC)
    expiry = end - timedelta(days=ACTIVE_WINDOW)

    try:
        with suppress_stdout(verbose):
            password = read_password()
            archive_dir = Path(args["archive_dir"] or "archives")
            archive_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            files = (f for f in archive_dir.iterdir() if f.is_file())
            archive = max(files, key=lambda f: f.stat().st_mtime, default=None)
            if archive is None or archive.stat().st_mtime < expiry.timestamp():
                with TemporaryDirectory() as temporary:
                    snapshot_arg = args.get("snapshot")
                    snapshot = Path(snapshot_arg) if snapshot_arg else None
                    commit = None
                    retrieved_at = None
                    if snapshot is None:
                        snapshot = Path(temporary) / "cvelist.zip"
                        commit = download_snapshot(snapshot)
                        retrieved_at = datetime.now(UTC)
                    collection = collect(
                        snapshot,
                        archive_dir,
                        password,
                        end=end,
                        commit=commit,
                        retrieved_at=retrieved_at,
                        enrich=paced_nvd_enrichment(),
                    )
                    archive = Path(collection["archive"])

            rows = read_batch(archive, password)
            if (
                len(rows) < 2
                or rows[0].get("type") != "inventory"
                or rows[-1].get("type") != "summary"
                or not isinstance(rows[-1].get("counts"), dict)
            ):
                raise ValueError(f"Invalid inventory header or summary in {archive}")
            header, *records, summary = rows
            return header, records, summary
    except Exception as exc:
        print(f"Goetia: {exc}", file=sys.stderr)
        return None
