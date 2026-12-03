"""Read and write immutable JSON Lines batches encrypted with GnuPG.

Each batch is a separate AES256 OpenPGP file with ZLIB compression. The
passphrase travels over a private pipe. Writers publish a complete batch
atomically and cannot replace one with the same ID.
"""

import json
import os
import re
import subprocess
from collections.abc import Iterable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory


class ArchiveError(Exception):
    """GnuPG failed to write or authenticate a batch."""


@contextmanager
def _gpg(password: str) -> Iterator[tuple[list[str], int]]:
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


def write_batch(
    directory: Path, batch_id: str, records: Iterable[dict], password: str
) -> Path:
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
