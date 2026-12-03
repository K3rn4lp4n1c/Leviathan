"""Look up public NVD CVE metadata for an ID already present in CVE List v5."""

import json
import re
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
BATCH_SIZE = 100
MAX_RESPONSE_BYTES = 8 * 1024 * 1024


class NvdError(RuntimeError):
    """The NVD lookup failed or returned an unexpected response."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


_open = build_opener(_NoRedirect()).open


def fetch_nvd(cve_id: str) -> dict | None:
    """Return one exact match, or None for a valid response without it."""
    return fetch_nvd_batch([cve_id]).get(cve_id)


def fetch_nvd_batch(cve_ids: list[str]) -> dict[str, dict]:
    """Return the subset of requested CVE IDs present in a valid response."""
    if not 1 <= len(cve_ids) <= BATCH_SIZE or len(set(cve_ids)) != len(cve_ids):
        raise ValueError("NVD requires 1 to 100 distinct CVE IDs")
    for cve_id in cve_ids:
        if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve_id):
            raise ValueError(f"Invalid CVE ID: {cve_id!r}")

    requested = set(cve_ids)
    batch_label = f"{len(requested)} CVE ID(s)"
    query = urlencode({"cveIds": ",".join(cve_ids)})
    request = Request(
        f"{NVD_API_URL}?{query}",
        headers={"Accept": "application/json", "User-Agent": "Leviathan-Goetia"},
    )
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
