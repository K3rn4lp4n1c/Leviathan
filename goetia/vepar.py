"""Index encrypted inventory batches by their recorded collection time.

If the registry disagrees with the archived batches, run
``python -m goetia --reindex`` to rebuild it from authenticated archive headers.
"""

import json
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from fcntl import LOCK_EX, flock
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TypedDict

from goetia.astaroth import read_batch

REGISTRY_NAME = "registry.json"
ARCHIVE_NAME = re.compile(
    r"(?P<batch_id>[A-Za-z0-9][A-Za-z0-9_-]{0,127})\.jsonl\.gpg"
)

type Inventory = tuple[dict, list[dict], dict]


class Batch(TypedDict):
    """Provenance available without decrypting the archived observations."""

    archive: str
    collected_at: str
    retrieved_at: str | None
    commit: str | None
    snapshot_sha256: str


@contextmanager
def registry_lock(directory: Path) -> Iterator[None]:
    """Serialize discovery, refresh, and registry publication."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (directory / ".registry.lock").open("a") as lock:
        flock(lock, LOCK_EX)
        yield


def parse_timestamp(value: str) -> datetime:
    """Parse an inventory timestamp with a time zone."""
    instant = datetime.fromisoformat(value)
    if instant.utcoffset() is None:
        raise ValueError("Batch timestamp must include a UTC offset")
    return instant


def load_registry(directory: Path) -> dict[str, Batch]:
    """Read and validate a version-one batch index."""
    try:
        payload = json.loads((directory / REGISTRY_NAME).read_text("utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise ValueError("Unsupported batch registry schema")
    batches = payload.get("batches")
    if not isinstance(batches, dict):
        raise ValueError("Invalid batch registry")
    for batch_id, batch in batches.items():
        archive_name = f"{batch_id}.jsonl.gpg"
        if (
            not ARCHIVE_NAME.fullmatch(archive_name)
            or not isinstance(batch, dict)
            or batch.get("archive") != archive_name
            or not isinstance(batch.get("collected_at"), str)
        ):
            raise ValueError(f"Invalid registry entry for {batch_id!r}")
        parse_timestamp(batch["collected_at"])
    return batches


def save_registry(directory: Path, batches: dict[str, Batch]) -> None:
    """Publish the index atomically while the caller holds the lock."""
    staged = None
    try:
        with NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=directory,
            prefix=".registry-",
            delete=False,
        ) as stream:
            staged = Path(stream.name)
            json.dump(
                {"schema_version": 1, "batches": batches},
                stream,
                indent=2,
                sort_keys=True,
            )
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        staged.replace(directory / REGISTRY_NAME)
        descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)


def open_inventory(path: Path, password: str) -> Inventory:
    """Authenticate the archive and validate its envelope before unpacking."""
    rows = read_batch(path, password)
    if (
        len(rows) < 2
        or rows[0].get("type") != "inventory"
        or rows[-1].get("type") != "summary"
        or not isinstance(rows[-1].get("counts"), dict)
    ):
        raise ValueError(f"Invalid inventory header or summary in {path}")
    header, *records, summary = rows
    return header, records, summary


def batch_metadata(path: Path, header: dict) -> tuple[str, Batch]:
    """Build a registry entry from an authenticated inventory header."""
    match = ARCHIVE_NAME.fullmatch(path.name)
    if match is None or match["batch_id"] != header.get("batch_id"):
        raise ValueError(f"Batch ID does not match archive name: {path.name}")
    collected_at = header["window"]["end"]
    parse_timestamp(collected_at)
    source = header["source"]
    retrieved_at = source["retrieved_at"]
    if retrieved_at is not None:
        parse_timestamp(retrieved_at)
    return match["batch_id"], {
        "archive": path.name,
        "collected_at": collected_at,
        "retrieved_at": retrieved_at,
        "commit": source["commit"],
        "snapshot_sha256": source["sha256"],
    }


def discover_batches(
    directory: Path, batches: dict[str, Batch], password: str
) -> None:
    """Index previously unregistered archives, including pre-registry batches."""
    for path in sorted(directory.glob("*.jsonl.gpg")):
        match = ARCHIVE_NAME.fullmatch(path.name)
        if match is None or match["batch_id"] in batches or not path.is_file():
            continue
        header, _, _ = open_inventory(path, password)
        batch_id, batch = batch_metadata(path, header)
        batches[batch_id] = batch


def latest_batch(
    directory: Path, batches: dict[str, Batch]
) -> tuple[str, Batch] | None:
    """Choose the newest batch that still has an archive on disk."""
    return max(
        (
            (batch_id, batch)
            for batch_id, batch in batches.items()
            if (directory / batch["archive"]).is_file()
        ),
        key=lambda entry: (parse_timestamp(entry[1]["collected_at"]), entry[0]),
        default=None,
    )
