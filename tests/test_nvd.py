"""Tests for the NVD advisory metadata adapter."""

import io
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from goetia.dantalion import NVD_API_URL, NvdError, fetch_nvd


class NvdTests(unittest.TestCase):
    cve_id = "CVE-2099-4321"

    def test_returns_only_the_requested_cve(self):
        record = {"id": self.cve_id, "vulnStatus": "Received"}
        body = json.dumps({"totalResults": 1, "vulnerabilities": [{"cve": record}]})
        with patch("goetia.dantalion._open", return_value=io.BytesIO(body.encode())) as open_url:
            self.assertEqual(fetch_nvd(self.cve_id), record)
        self.assertEqual(open_url.call_args.args[0].full_url, f"{NVD_API_URL}?cveIds={self.cve_id}")

    def test_valid_empty_response(self):
        body = b'{"totalResults": 0, "vulnerabilities": []}'
        with patch("goetia.dantalion._open", return_value=io.BytesIO(body)):
            self.assertIsNone(fetch_nvd(self.cve_id))

    def test_invalid_and_inconsistent_responses_are_errors(self):
        wrong_record = {"id": "CVE-2099-1111"}
        bodies = (
            b"<html></html>",
            b'{"totalResults": 1, "vulnerabilities": []}',
            json.dumps({"totalResults": 1, "vulnerabilities": [{"cve": wrong_record}]}).encode(),
        )
        for body in bodies:
            with self.subTest(body=body):
                with patch("goetia.dantalion._open", return_value=io.BytesIO(body)):
                    with self.assertRaises(NvdError):
                        fetch_nvd(self.cve_id)

    def test_rate_limit_is_an_error(self):
        error = HTTPError(NVD_API_URL, 429, "Too Many Requests", {}, io.BytesIO())
        with patch("goetia.dantalion._open", side_effect=error):
            with self.assertRaisesRegex(NvdError, "HTTP 429"):
                fetch_nvd(self.cve_id)

    def test_invalid_cve_id_never_triggers_a_request(self):
        with patch("goetia.dantalion._open") as open_url:
            with self.assertRaises(ValueError):
                fetch_nvd("invalid")
        open_url.assert_not_called()
