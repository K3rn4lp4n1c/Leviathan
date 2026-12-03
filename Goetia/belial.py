"""Apply the inventory window and write source observations to an archive."""

from collections import Counter
from datetime import UTC, datetime, timedelta
from functools import wraps
from time import monotonic, sleep
from uuid import uuid4

from .abaddon import write_batch
from .astaroth import BATCH_SIZE, NvdError
from .azazel import iter_records, snapshot_digest


def paced(get_record, interval=6.1):
    """Space sequential public NVD requests by at least interval seconds."""
    next_request = 0.0

    @wraps(get_record)
    def fetch(cve_ids):
        nonlocal next_request
        sleep(max(0.0, next_request - monotonic()))
        next_request = monotonic() + interval
        return get_record(cve_ids)

    return fetch


def publication_status(metadata, start, end):
    state = metadata.get("state")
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


def collect(path, archive_dir, password, *, end, commit, retrieved_at, enrich):
    """Archive unique in-window observations and records with unresolved metadata."""
    start = end - timedelta(hours=24)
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

    def enrich_batch(batch):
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

    def records():
        yield {
            "type": "inventory",
            "schema_version": 1,
            "batch_id": batch_id,
            "window": {"start": start.isoformat(), "end": end.isoformat()},
            "source": source,
        }
        seen = {}
        batch = []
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
