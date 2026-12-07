"""Load an existing inventory batch or collect and open a fresh batch."""

import os
import sys
from collections.abc import Generator
from contextlib import contextmanager, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from goetia.andras import download_snapshot
from goetia.astaroth import collect
from goetia.dantalion import paced_nvd_enrichment
from goetia.vepar import (
    REGISTRY_NAME,
    Inventory,
    batch_metadata,
    discover_batches,
    latest_batch,
    load_registry,
    open_inventory,
    parse_timestamp,
    registry_lock,
    save_registry,
)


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
    args: dict[str, str | None] | None = None, verbose: bool = True
) -> Inventory | None:
    """Read the newest active batch or collect a replacement if it expired."""
    options = args or {}
    directory = Path(options.get("archive_dir") or "archives")
    snapshot_arg = options.get("snapshot")

    try:
        with suppress_stdout(not verbose), registry_lock(directory):
            end = datetime.now(UTC)
            expiry = end - timedelta(days=ACTIVE_WINDOW)
            password = read_password()
            batches = load_registry(directory)
            known_count = len(batches)
            discover_batches(directory, batches, password)
            if (
                len(batches) != known_count
                or not (directory / REGISTRY_NAME).exists()
            ):
                save_registry(directory, batches)

            latest = latest_batch(directory, batches)
            if snapshot_arg is None and latest is not None:
                batch_id, batch = latest
                if parse_timestamp(batch["collected_at"]) >= expiry:
                    archive = directory / batch["archive"]
                    inventory = open_inventory(archive, password)
                    if batch_metadata(archive, inventory[0]) != (batch_id, batch):
                        raise ValueError(f"Registry metadata differs from {archive}")
                    return inventory

            with TemporaryDirectory() as temporary:
                commit = None
                retrieved_at = None
                if snapshot_arg is None:
                    snapshot = Path(temporary) / "cvelist.zip"
                    commit = download_snapshot(snapshot)
                    retrieved_at = datetime.now(UTC)
                else:
                    snapshot = Path(snapshot_arg)
                collection = collect(
                    snapshot,
                    directory,
                    password,
                    end=end,
                    commit=commit,
                    retrieved_at=retrieved_at,
                    enrich=paced_nvd_enrichment(),
                )
            archive = Path(collection["archive"])
            inventory = open_inventory(archive, password)
            batch_id, batch = batch_metadata(archive, inventory[0])
            batches[batch_id] = batch
            save_registry(directory, batches)
            return inventory
    except Exception as exc:
        print(f"Goetia: {exc}", file=sys.stderr)
        return None
