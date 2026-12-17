"""Collect, screen, and hand off one named CVE outside the daily inventory.

Daily batches cover a 24-hour publication window, so an older CVE chosen
for a pilot never appears in one. ``request_handoff`` fetches the
official record for one CVE ID from the CVE Services API (CVE List v5
JSON), enriches it from NVD, and passes it through the same
``screen_inventory`` path as a batch: the record is stored in
``source_records``, PoC metadata is screened, and a handoff is published
only if the screen prepares it. The record is marked
``inventory_status: requested`` and its batch ID starts with
``requested-``; it is not written to the encrypted archive, so it never
becomes the active daily batch. The disclosure-age selection policy
(``goetia.eligos``) applies on the request date: a CVE outside the window
gets no handoff unless the request carries an override, a named person and
a written reason, which is recorded with the selection decision.
"""

import hashlib
import json
import re
import sqlite3
from collections.abc import Callable
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import uuid4

from goetia.amon import screen_inventory
from goetia.dantalion import NvdError, fetch_nvd_batch
from goetia.eligos import OverrideError, check_override
from goetia.orobas import CheckFn
from mephisto import selection_decision

CVE_SERVICES_URL = "https://cveawg.mitre.org/api/cve/{cve_id}"
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
MAX_RECORD_BYTES = 8 * 1024 * 1024


class RequestError(RuntimeError):
    """The CVE record could not be fetched or is not publishable."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


_open = build_opener(_NoRedirect()).open


def fetch_record(cve_id: str) -> bytes:
    """Return the raw CVE List v5 JSON for one CVE from CVE Services."""
    request = Request(CVE_SERVICES_URL.format(cve_id=cve_id),
                      headers={"Accept": "application/json"})
    try:
        with _open(request, timeout=30) as response:
            body = response.read(MAX_RECORD_BYTES + 1)
    except HTTPError as error:
        error.close()
        raise RequestError(f"CVE Services returned HTTP {error.code} for {cve_id}") from error
    except (URLError, TimeoutError) as error:
        raise RequestError(f"CVE Services unreachable: {error}") from error
    if len(body) > MAX_RECORD_BYTES:
        raise RequestError("CVE record exceeds the size limit")
    return body


def request_handoff(
    cve_id: str,
    database: Path,
    *,
    fetch: Callable[[str], bytes] = fetch_record,
    enrich: Callable[[list[str]], dict[str, dict]] = fetch_nvd_batch,
    exploitdb: Callable[[str], dict] | None = None,
    metasploit: Callable[[str], dict] | None = None,
    checks: dict[str, CheckFn] | None = None,
    override: tuple[str, str] | None = None,
) -> dict:
    """Screen one CVE and return the screening counts, selection, and any handoff ID.

    ``override`` is a person and a written reason to publish a CVE outside
    the disclosure window.
    """
    cve_id = cve_id.strip().upper()
    if not CVE_ID.fullmatch(cve_id):
        raise RequestError(f"invalid CVE ID: {cve_id!r}")
    if override is not None:
        try:
            override = check_override(*override)
        except OverrideError as error:
            raise RequestError(str(error)) from error
    raw = fetch(cve_id)
    try:
        record = json.loads(raw)
    except json.JSONDecodeError as error:
        raise RequestError(f"CVE record is not JSON: {error}") from error
    metadata = record.get("cveMetadata", {}) if isinstance(record, dict) else {}
    if metadata.get("cveId") != cve_id:
        raise RequestError(f"CVE Services returned {metadata.get('cveId')!r}, not {cve_id}")
    if metadata.get("state") != "PUBLISHED":
        raise RequestError(f"{cve_id} is {metadata.get('state')}, not PUBLISHED")

    checked_at = datetime.now(UTC).isoformat()
    try:
        match = enrich([cve_id]).get(cve_id)
        nvd = ({"status": "found", "record": match} if match is not None
               else {"status": "missing"})
    except NvdError as error:
        nvd = {"status": "error", "error": str(error)}
    batch_id = f"requested-{uuid4().hex}"
    header = {
        "type": "inventory", "schema_version": 1, "batch_id": batch_id, "window": None,
        "source": {"name": "CVE Services API", "url": CVE_SERVICES_URL.format(cve_id=cve_id),
                   "sha256": hashlib.sha256(raw).hexdigest(), "retrieved_at": checked_at},
    }
    observation = {
        "type": "cve", "record_id": cve_id, "inventory_status": "requested",
        "cve_list_sha256": hashlib.sha256(raw).hexdigest(), "cve_list": record,
        "nvd": {"api_version": "2.0", "checked_at": checked_at, **nvd},
    }
    counts = screen_inventory((header, [observation], {"counts": {}}), database,
                              exploitdb=exploitdb, metasploit=metasploit, checks=checks,
                              overrides={cve_id: override} if override else None)
    with closing(sqlite3.connect(database)) as connection:
        row = connection.execute(
            "SELECT handoff_id FROM handoffs WHERE handoff_id LIKE ? || '%'",
            (f"handoff:{batch_id}:{cve_id}:",),
        ).fetchone()
        decided = connection.execute(
            "SELECT handoff_id FROM selection_decisions WHERE handoff_id LIKE ? || '%' "
            "ORDER BY decided_at DESC LIMIT 1", (f"handoff:{batch_id}:{cve_id}:",)).fetchone()
        selection = selection_decision(connection, decided[0]) if decided else None
    return {"cve_id": cve_id, "batch_id": batch_id, "nvd": nvd["status"], **counts,
            "selection": selection, "handoff_id": row[0] if row else None}
