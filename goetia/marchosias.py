"""Fetch public PoC metadata without downloading exploit or module source.

Every Exploit-DB entry and every Metasploit exploit or auxiliary module that
names a CVE is kept. ``verified`` is true only for a verified Exploit-DB
entry or an exploit module ranked good or better (a strong signal); other
matches are weak signals for human review.

Transient feed read failures are retried twice (three total attempts). A
malformed or oversized response fails closed immediately.
"""

import csv
import io
import json
import re
from http.client import IncompleteRead
from time import sleep
from collections.abc import Callable
from urllib.request import Request, urlopen


EXPLOITDB_URL = (
    "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
)
METASPLOIT_METADATA_URL = (
    "https://raw.githubusercontent.com/rapid7/metasploit-framework/"
    "master/db/modules_metadata_base.json"
)
EXPLOITDB_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
GOOD_RANK = {"good", "great", "excellent"}
GOOD_RANK_NUMBER = 400
METASPLOIT_RANK_NAMES = {
    0: "manual",
    100: "low",
    200: "average",
    300: "normal",
    400: "good",
    500: "great",
    600: "excellent",
}
METADATA_RETRIES = 2


class SourceMetadataError(RuntimeError):
    """A public metadata source was unavailable or malformed."""


class MetadataCatalog:
    """Load each public metadata index once and expose CVE lookups."""

    def __init__(self, fetch: Callable[[str], bytes] | None = None) -> None:
        self._fetch = fetch or _get
        self._exploitdb: dict[str, dict] | None = None
        self._metasploit: dict[str, dict] | None = None

    def exploitdb(self, cve_id: str) -> dict:
        if self._exploitdb is None:
            self._exploitdb = _parse_exploitdb(self._fetch(EXPLOITDB_URL))
        return self._exploitdb.get(cve_id.upper(), {
            "source": "exploitdb", "verified": False, "matches": []
        })

    def metasploit(self, cve_id: str) -> dict:
        if self._metasploit is None:
            self._metasploit = _parse_metasploit(self._fetch(METASPLOIT_METADATA_URL))
        return self._metasploit.get(cve_id.upper(), {
            "source": "metasploit", "verified": False, "matches": []
        })


def _get(url: str, maximum: int = 64 * 1024 * 1024) -> bytes:
    request = Request(url, headers={"Accept": "text/csv, application/json"})
    last_error: Exception | None = None
    for attempt in range(METADATA_RETRIES + 1):
        try:
            with urlopen(request, timeout=60) as response:
                payload = response.read(maximum + 1)
            if len(payload) > maximum:
                raise SourceMetadataError(f"metadata source response is too large: {url}")
            return payload
        except (OSError, IncompleteRead) as error:
            last_error = error
            if attempt < METADATA_RETRIES:
                sleep(1.0 * (attempt + 1))
    raise SourceMetadataError(
        f"metadata source request failed after {METADATA_RETRIES} retries: {url}"
    ) from last_error


def _parse_exploitdb(raw: bytes) -> dict[str, dict]:
    try:
        rows = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
        required = {
            "id", "description", "date_published", "verified", "codes",
            "source_url", "application_url",
        }
        if not rows.fieldnames or not required.issubset(rows.fieldnames):
            raise SourceMetadataError("Exploit-DB metadata is missing required columns")
        results: dict[str, dict] = {}
        for row in rows:
            codes = row.get("codes", "") or ""
            description = row.get("description", "") or ""
            ids = {item.upper() for item in EXPLOITDB_CVE.findall(f"{codes};{description}")}
            verified = str(row.get("verified", "")).strip() == "1"
            match = {"id": row.get("id"), "date_published": row.get("date_published"),
                     "verified": row.get("verified"), "source_url": row.get("source_url"),
                     "application_url": row.get("application_url")}
            for cve_id in ids:
                entry = results.setdefault(
                    cve_id, {"source": "exploitdb", "verified": False, "matches": []})
                entry["matches"].append(match)
                entry["verified"] = entry["verified"] or verified
        return results
    except (UnicodeError, csv.Error, TypeError) as error:
        raise SourceMetadataError("Exploit-DB metadata is malformed") from error


def _parse_metasploit(raw: bytes) -> dict[str, dict]:
    try:
        payload = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError, TypeError) as error:
        raise SourceMetadataError("Metasploit metadata is malformed") from error
    if not isinstance(payload, dict):
        raise SourceMetadataError("Metasploit metadata is not an object")
    if not payload:
        raise SourceMetadataError("Metasploit metadata contains no modules")
    results: dict[str, dict] = {}
    for module_path, module in payload.items():
        if not isinstance(module, dict):
            raise SourceMetadataError("Metasploit module metadata is malformed")
        references = module.get("references")
        if not isinstance(references, list) or "type" not in module or "rank" not in module:
            raise SourceMetadataError("Metasploit module metadata is missing required fields")
        if any(
            not isinstance(reference, str)
            and (not isinstance(reference, (list, tuple)) or len(reference) != 2)
            for reference in references
        ):
            raise SourceMetadataError("Metasploit module references are malformed")
        raw_rank = module.get("rank")
        if isinstance(raw_rank, (int, float)):
            rank_number = int(raw_rank)
            rank = METASPLOIT_RANK_NAMES.get(rank_number, str(raw_rank))
            verified_rank = rank_number >= GOOD_RANK_NUMBER
        else:
            rank = str(raw_rank).lower()
            verified_rank = rank in GOOD_RANK
        module_type = module.get("type")
        if module_type not in {"exploit", "auxiliary"}:
            continue
        for reference in references:
            if isinstance(reference, str):
                key = reference.upper()
            elif str(reference[0]).upper() == "CVE":
                key = str(reference[1]).upper()
                if not key.startswith("CVE-"):
                    key = f"CVE-{key}"
            else:
                continue
            if EXPLOITDB_CVE.fullmatch(key):
                entry = results.setdefault(
                    key, {"source": "metasploit", "verified": False, "matches": []})
                entry["matches"].append({"module": module_path, "rank": rank,
                                         "type": module_type})
                entry["verified"] = entry["verified"] or (
                    module_type == "exploit" and verified_rank)
    return results
