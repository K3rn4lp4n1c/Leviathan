"""Read and write immutable JSON Lines batches encrypted with GnuPG.

Each batch is a separate AES256 OpenPGP file with ZLIB compression. The
passphrase travels over a private pipe. Writers publish a complete batch
atomically and cannot replace one with the same ID.
"""

import os
import re
import json
import subprocess
from uuid import uuid4
from pathlib import Path
from typing import Literal
from collections import Counter
from datetime import UTC, datetime, timedelta
from collections.abc import Iterable, Iterator, Generator, Callable
from contextlib import contextmanager, suppress
from tempfile import NamedTemporaryFile, TemporaryDirectory


from goetia.dantalion import BATCH_SIZE, NvdError
from goetia.andras import iter_records, snapshot_digest

WINDOW_HOURS = 24


class ArchiveError(Exception):
    """GnuPG failed to write or authenticate a batch."""


@contextmanager
def _gpg(password: str) -> Generator[tuple[list[str], int], None, None]:
    """Yield a GnuPG command and a private file descriptor for the passphrase."""
    if not password or any(char in password for char in "\r\n\x00"):
        raise ValueError("archive password must be nonempty and single line")
    passphrase = password.encode("utf-8") + b"\n"
    if len(passphrase) > 512:
        raise ValueError("archive password must fit in 511 UTF-8 bytes")

    with TemporaryDirectory(prefix="goetia-gpg-") as home:
        reader, writer = os.pipe()
        try:
            try:
                os.write(writer, passphrase)
            finally:
                os.close(writer)
            yield [
                "gpg", "--no-options", "--homedir", home, "--batch", "--no-tty",
                "--pinentry-mode", "loopback", "--no-symkey-cache",
                "--passphrase-fd", str(reader), "--output", "-",
            ], reader
        except FileNotFoundError as error:
            if error.filename != "gpg":
                raise
            raise ArchiveError("GnuPG executable 'gpg' is required") from error
        finally:
            os.close(reader)


def write_batch(directory: Path, batch_id: str, records: Iterable[dict], password: str) -> Path:
    """Publish a private batch, raising FileExistsError for a duplicate ID."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", batch_id):
        raise ValueError("invalid archive batch ID")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination = directory / f"{batch_id}.jsonl.gpg"
    temporary_path = None
    try:
        with _gpg(password) as (command, passphrase_fd):
            with NamedTemporaryFile(dir=directory, prefix=".batch-", delete=False) as output:
                temporary_path = Path(output.name)
                with subprocess.Popen(
                    command + ["--cipher-algo", "AES256", "--compress-algo", "ZLIB", "--symmetric"],
                    stdin=subprocess.PIPE,
                    stdout=output,
                    stderr=subprocess.DEVNULL,
                    pass_fds=(passphrase_fd,),
                ) as process:
                    if process.stdin is None:
                        raise ArchiveError("GnuPG stopped before it could encrypt the archive batch")                                            
                    try:
                        for record in records:
                            if not isinstance(record, dict):
                                raise ValueError("archive records must be JSON objects")
                            line = json.dumps(record, ensure_ascii=False, allow_nan=False)
                            process.stdin.write(line.encode("utf-8") + b"\n")
                        process.stdin.close()
                    except BaseException:
                        process.kill()
                        with suppress(BrokenPipeError):
                            process.stdin.close()
                        raise
                    if process.wait() != 0:
                        raise ArchiveError("GnuPG could not encrypt the archive batch")
                os.fsync(output.fileno())

        os.link(temporary_path, destination)
        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return destination
    except BrokenPipeError as error:
        raise ArchiveError("GnuPG stopped before it could encrypt the archive batch") from error
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def read_batch(path: Path, password: str) -> list[dict]:
    """Return records only after GnuPG authenticates the complete batch."""
    with _gpg(password) as (command, passphrase_fd), path.open("rb") as source:
        result = subprocess.run(
            command + ["--decrypt"],
            stdin=source,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            pass_fds=(passphrase_fd,),
            check=False,
        )
    if result.returncode:
        raise ArchiveError("GnuPG could not authenticate the archive batch")
    try:
        records = [json.loads(line) for line in result.stdout.splitlines()]
        if not all(isinstance(record, dict) for record in records):
            raise ValueError("archive contains a value other than a JSON object")
    except (ValueError, UnicodeError) as error:
        raise ArchiveError("archive batch does not contain valid JSON objects") from error
    return records


def publication_status(metadata: dict, start: datetime, end: datetime) -> Literal[
    "outside_window", "rejected_by_registry", "unresolved_status",
    "unresolved_date", "in_window"]:
    """Return the status of a CVE List record relative to the inventory window.

    CVE List v5 specifies that its datePublished/dateUpdated timestamps are
    UTC even when the JSON omits an explicit offset.  The current collector
    deliberately marks an offset-less timestamp as ``unresolved_date`` until
    that normalization is made explicit and covered by tests.
    """
    state: str = metadata.get("state", "UNKNOWN")
    if state == "REJECTED":
        return "rejected_by_registry"
    if state != "PUBLISHED":
        return "unresolved_status"
    try:
        published = datetime.fromisoformat(metadata["datePublished"])
        if published.utcoffset() is None:
            raise ValueError("Missing UTC offset")
    except (ValueError, KeyError, TypeError):
        return "unresolved_date"
    if start <= published <= end:
        return "in_window"
    return "outside_window"


def collect(path: Path, archive_dir: Path, password: str, *,
            end: datetime, commit: str | None, retrieved_at: datetime | None,
            enrich: Callable[[list[str]], dict[str, dict]]):
    """Archive unique in-window observations and records with unresolved metadata."""
    start = end - timedelta(hours=WINDOW_HOURS)
    batch_id = uuid4().hex
    counts = Counter(dict.fromkeys((
        "records_read", "duplicate_records", "outside_window",
        "rejected_by_registry", "unresolved_status", "unresolved_date",
        "in_window", "nvd_found", "nvd_missing", "nvd_errors",
    ), 0))
    source = {
        "name": "CVE List v5",
        "commit": commit,
        "sha256": snapshot_digest(path),
        "retrieved_at": retrieved_at.isoformat() if retrieved_at else None,
    }

    def enrich_batch(batch: list[dict]) -> Iterator[dict]:
        """Add NVD metadata to each observation in a batch."""
        error = None
        try:
            matches = enrich([item["record_id"] for item in batch])
        except NvdError as exc:
            error = str(exc)
            matches = {}
        checked_at = datetime.now(UTC).isoformat()
        for item in batch:
            supplemental = matches.get(item["record_id"])
            if error is not None:
                result = {"status": "error", "error": error}
                counts["nvd_errors"] += 1
            elif supplemental is None:
                result = {"status": "missing"}
                counts["nvd_missing"] += 1
            else:
                result = {"status": "found", "record": supplemental}
                counts["nvd_found"] += 1
            item["nvd"] = {"api_version": "2.0", "checked_at": checked_at, **result}
            yield item

    def records() -> Iterator[dict]:
        """Yield all unique in-window observations and records with unresolved metadata."""
        yield {
            "type": "inventory",
            "schema_version": 1,
            "batch_id": batch_id,
            "window": {"start": start.isoformat(), "end": end.isoformat()},
            "source": source,
        }
        seen: dict[str, bytes] = {}
        batch: list[dict] = []
        for cve_id, payload, digest in iter_records(path):
            counts["records_read"] += 1
            previous = seen.get(cve_id)
            if previous is not None:
                if previous != digest:
                    raise ValueError(f"Conflicting CVE List records for {cve_id}")
                counts["duplicate_records"] += 1
                continue
            seen[cve_id] = digest
            status = publication_status(payload["cveMetadata"], start, end)
            counts[status] += 1
            if status in {"outside_window", "rejected_by_registry"}:
                continue

            observation = {
                "type": "cve",
                "record_id": cve_id,
                "inventory_status": status,
                "cve_list_sha256": digest.hex(),
                "cve_list": payload,
            }
            if status != "in_window":
                yield observation
                continue
            batch.append(observation)
            if len(batch) == BATCH_SIZE:
                yield from enrich_batch(batch)
                batch.clear()

        if batch:
            yield from enrich_batch(batch)
        yield {"type": "summary", "counts": dict(counts)}

    archive_path = write_batch(archive_dir, batch_id, records(), password)
    return {"archive": str(archive_path), "batch_id": batch_id, **counts}
