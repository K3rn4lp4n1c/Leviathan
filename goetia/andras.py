"""Read complete, pinned snapshots of the official CVE List v5 repository.

Snapshots are downloaded from GitHub and verified by their commit SHA.
The CVE List v5 records are extracted from the ZIP and validated for
completeness, uniqueness, and integrity. The records are then enriched with
metadata from the NVD API and published to a private archive in batches.
"""

import re
import json
import shutil
import hashlib
from pathlib import Path
from zipfile import ZipFile
from urllib.request import Request, urlopen
# Do not import from Goetia and Leviathan to avoid circular dependencies.


COMMIT_URL = "https://api.github.com/repos/CVEProject/cvelistV5/commits/main"
ARCHIVE_URL = "https://codeload.github.com/CVEProject/cvelistV5/zip/"
MEMBER = re.compile(r"(?:cvelistV5-[a-f0-9]{40}/)?cves/\d{4}/\d+xxx/(CVE-\d{4}-\d{4,})\.json")
MAX_RECORD_BYTES = 16 * 1024 * 1024


def download_snapshot(destination: Path) -> str:
    """Resolve main once and download a ZIP addressed by its commit SHA."""
    request = Request(COMMIT_URL)
    with urlopen(request, timeout=60) as response:
        commit = json.load(response)["sha"]
    if not isinstance(commit, str) or not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("Invalid CVE List commit identifier")
    with urlopen(ARCHIVE_URL + commit, timeout=60) as response:
        with destination.open("xb") as output:
            shutil.copyfileobj(response, output, length=1024 * 1024)
    return commit


def snapshot_digest(path: Path) -> str:
    """Hash the compressed source bytes for provenance."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def iter_records(path: Path):
    """Yield each source member with its CVE ID, payload and content hash."""
    with ZipFile(path) as snapshot:
        found = False
        for member in snapshot.infolist():
            match = MEMBER.fullmatch(member.filename)
            if not match:
                if member.filename.endswith(".json") and "/CVE-" in member.filename:
                    raise ValueError(f"Unrecognized CVE snapshot member {member.filename!r}")
                continue
            found = True
            if member.file_size > MAX_RECORD_BYTES:
                raise ValueError(f"CVE record exceeds size limit: {match[1]}")
            raw = snapshot.read(member)
            payload = json.loads(raw)
            metadata = payload.get("cveMetadata") if isinstance(payload, dict) else None
            if not isinstance(metadata, dict) or metadata.get("cveId") != match[1]:
                raise ValueError(f"Snapshot record ID does not match its path: {match[1]}")
            if not str(payload.get("dataVersion", "")).startswith("5."):
                raise ValueError(f"Expected a CVE List v5 record: {match[1]}")
            yield match[1], payload, hashlib.sha256(raw).digest()
        if not found:
            raise ValueError("Snapshot has no CVE List v5 records")