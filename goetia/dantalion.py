"""Look up public NVD CVE metadata for an ID already present in CVE List v5.

For each CVE List record, the NVD API is queried for supplemental metadata.
The NVD API is rate-limited to 5 requests per 30 seconds, so the
requests are paced to avoid being blocked. The NVD API is also unreliable,
so the enrichment function is designed to tolerate transient failures and
return a status for each record indicating whether the metadata was found,
missing, or could not be retrieved due to an error.
"""

import re
import json
from typing import Callable
from functools import wraps
from time import monotonic, sleep
from urllib.error import HTTPError
from urllib.parse import urlencode
from http.client import HTTPException
from urllib.request import HTTPRedirectHandler, Request, build_opener
# Do not import from Goetia.Paimon and Leviathan to avoid circular dependencies.


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
BATCH_SIZE = 100
MAX_RESPONSE_BYTES = 8 * 1024 * 1024


class NvdError(RuntimeError):
    """The NVD lookup failed or returned an unexpected response."""


class _NoRedirect(HTTPRedirectHandler):
    """Prevent automatic redirection of NVD requests, which is not supported."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_nvd_batch(cve_ids: list[str]) -> dict[str, dict]:
    """Return the subset of requested CVE IDs present in a valid response."""
    if not 1 <= len(cve_ids) <= BATCH_SIZE or len(set(cve_ids)) != len(cve_ids):
        raise ValueError("NVD requires 1 to 100 distinct CVE IDs")
    
    _open = build_opener(_NoRedirect()).open
    for cve_id in cve_ids:
        if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve_id):
            raise ValueError(f"Invalid CVE ID: {cve_id!r}")

    requested = set(cve_ids)
    batch_label = f"{len(requested)} CVE ID(s)"
    query = urlencode({"cveIds": ",".join(cve_ids)})
    request = Request(f"{NVD_API_URL}?{query}", headers={"Accept": "application/json"})

    try:
        with _open(request, timeout=30) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as exc:
        exc.close()
        raise NvdError(f"NVD returned HTTP {exc.code} for {batch_label}") from exc
    except (OSError, HTTPException) as exc:
        raise NvdError(f"NVD request failed for {batch_label}: {exc}") from exc

    if len(body) > MAX_RESPONSE_BYTES:
        raise NvdError(f"NVD response is too large for {batch_label}")
    try:
        result = json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise NvdError(f"NVD returned invalid JSON for {batch_label}") from exc
    if not isinstance(result, dict):
        raise NvdError(f"NVD returned an invalid response for {batch_label}")
    entries = result.get("vulnerabilities")
    total = result.get("totalResults")
    if not isinstance(entries, list) or type(total) is not int or total != len(entries):
        raise NvdError(f"NVD returned an inconsistent result count for {batch_label}")
    matches = {}
    for entry in entries:
        record = entry.get("cve") if isinstance(entry, dict) else None
        record_id = record.get("id") if isinstance(record, dict) else None
        if not isinstance(record_id, str) or record_id not in requested or record_id in matches:
            raise NvdError(f"NVD returned unexpected CVE results for {batch_label}")
        matches[record_id] = record
    return matches


def fetch_nvd(cve_id: str) -> dict | None:
    """Return one exact match, or None for a valid response without it."""
    return fetch_nvd_batch([cve_id]).get(cve_id)


def paced[**P, R](get_record: Callable[P, R], interval=6.1) -> Callable[P, R]:
    """Space sequential public NVD requests by at least interval seconds."""
    next_request = 0.0

    @wraps(get_record)
    def fetch(*args: P.args, **kwargs: P.kwargs) -> R:
        nonlocal next_request
        sleep(max(0.0, next_request - monotonic()))
        next_request = monotonic() + interval
        return get_record(*args, **kwargs)

    return fetch


def paced_nvd_enrichment():
    """Return a function that looks up NVD metadata for a batch of CVE IDs."""
    return paced(fetch_nvd_batch)