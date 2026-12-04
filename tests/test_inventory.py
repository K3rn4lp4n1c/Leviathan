"""Offline integration of the CLI, CVE ZIP, NVD parser and GnuPG archive."""

from contextlib import chdir, redirect_stdout
from datetime import UTC, datetime, timedelta
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.error import URLError
from urllib.parse import parse_qs, urlsplit
from zipfile import ZipFile

from goetia.__main__ import main
from goetia.astaroth import read_batch
from goetia.andras import ARCHIVE_URL, COMMIT_URL, download_snapshot, snapshot_digest


def add_record(snapshot, number, published, state="PUBLISHED", bucket="9xxx"):
    cve_id = f"CVE-2000-{number}"
    snapshot.writestr(f"cves/2000/{bucket}/{cve_id}.json", json.dumps({
        "dataType": "CVE_RECORD",
        "dataVersion": "5.2",
        "cveMetadata": {"cveId": cve_id, "datePublished": published, "state": state},
        "containers": {"cna": {"affected": [{"product": "Fixture product"}]}},
    }))
    return cve_id


class SnapshotDownloadTest(unittest.TestCase):
    def test_download_uses_resolved_commit_for_full_zip(self):
        commit = "a" * 40
        with TemporaryDirectory() as work:
            destination = Path(work) / "list.zip"
            with patch("goetia.andras.urlopen", side_effect=[
                io.BytesIO(json.dumps({"sha": commit}).encode()),
                io.BytesIO(b"fixture archive bytes"),
            ]) as request:
                self.assertEqual(download_snapshot(destination), commit)
            self.assertEqual(request.call_args_list[0].args[0].full_url, COMMIT_URL)
            self.assertEqual(request.call_args_list[1].args[0], ARCHIVE_URL + commit)
            self.assertEqual(destination.read_bytes(), b"fixture archive bytes")


class InventoryIntegrationTest(unittest.TestCase):
    def test_cli_filters_and_archives_with_nvd_source_outcomes(self):
        end = datetime(2026, 12, 3, 8, tzinfo=UTC)
        start = end - timedelta(hours=24)

        with TemporaryDirectory() as work, chdir(work):
            Path(".env").write_text('GOETIA_ARCHIVE_PASSWORD="test # password"\n')
            source = Path("fixture.zip")
            with ZipFile(source, "w") as snapshot:
                found = add_record(snapshot, 9001, start.isoformat())
                missing = add_record(snapshot, 9002, end.isoformat())
                failure = add_record(snapshot, 9003, (end - timedelta(hours=1)).isoformat())
                add_record(snapshot, 9004, (start - timedelta(microseconds=1)).isoformat())
                add_record(snapshot, 9005, (end + timedelta(microseconds=1)).isoformat())
                add_record(snapshot, 9006, end.isoformat(), "REJECTED")
                unresolved = add_record(snapshot, 9007, "unknown")
                add_record(snapshot, 9001, start.isoformat(), bucket="8xxx")

            calls = []

            def nvd_http(request, *, timeout):
                cve_ids = parse_qs(urlsplit(request.full_url).query)["cveIds"][0].split(",")
                calls.append(cve_ids)
                if failure in cve_ids:
                    raise URLError("fixture network error")
                matches = [{"cve": {"id": found}}] if found in cve_ids else []
                return io.BytesIO(json.dumps({
                    "totalResults": len(matches), "vulnerabilities": matches,
                }).encode())

            with (
                patch("goetia.paimon.datetime") as clock,
                patch("goetia.dantalion._open", side_effect=nvd_http),
                patch("goetia.dantalion.sleep"),
                patch("goetia.astaroth.BATCH_SIZE", 2),
                redirect_stdout(io.StringIO()) as stdout,
            ):
                clock.now.return_value = end
                exit_status = main(["--snapshot", str(source)])

            self.assertEqual(exit_status, 2)
            self.assertEqual(calls, [[found, missing], [failure]])
            summary = json.loads(stdout.getvalue())
            archive = Path("archives") / f"{summary[0]['batch_id']}.jsonl.gpg"
            self.assertEqual(list(Path("archives").glob("*.jsonl.gpg")), [archive])
            entries = read_batch(archive, "test # password")
            self.assertEqual(entries[0]["window"], {
                "start": start.isoformat(), "end": end.isoformat(),
            })
            self.assertEqual(entries[0]["source"]["sha256"], snapshot_digest(source))
            records = {entry["record_id"]: entry for entry in entries[1:-1]}
            self.assertEqual(set(records), {found, missing, failure, unresolved})
            self.assertEqual(records[found]["nvd"]["record"]["id"], found)
            self.assertEqual(records[missing]["nvd"]["status"], "missing")
            self.assertEqual(records[failure]["nvd"]["status"], "error")
            self.assertEqual(records[unresolved]["inventory_status"], "unresolved_date")
            self.assertEqual(entries[-1]["counts"], {
                "records_read": 8, "duplicate_records": 1, "outside_window": 2,
                "rejected_by_registry": 1, "unresolved_status": 0, "unresolved_date": 1,
                "in_window": 3, "nvd_found": 1, "nvd_missing": 1, "nvd_errors": 1,
            })
            self.assertEqual(summary[2]["counts"], entries[-1]["counts"])
