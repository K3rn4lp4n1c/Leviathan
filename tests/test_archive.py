"""Round trip and publication tests for the encrypted batch store."""

import shutil
import stat
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from goetia.astaroth import ArchiveError, read_batch, write_batch


@unittest.skipUnless(shutil.which("gpg"), "GnuPG is required")
class ArchiveTest(unittest.TestCase):
    password = "archive test passphrase"

    def test_round_trip_and_duplicate_protection(self):
        records = [{"revision": 1, "note": "café\nfollow-up"}, {"revision": 2}]
        with TemporaryDirectory() as directory:
            output = Path(directory)
            archive = write_batch(output, "batch-01", iter(records), self.password)
            self.assertEqual(stat.S_IMODE(archive.stat().st_mode), 0o600)
            self.assertEqual(read_batch(archive, self.password), records)
            with self.assertRaises(ArchiveError):
                read_batch(archive, "incorrect password")
            original_bytes = archive.read_bytes()
            with self.assertRaises(FileExistsError):
                write_batch(output, "batch-01", [{"revision": 3}], self.password)
            self.assertEqual(archive.read_bytes(), original_bytes)
            self.assertEqual(list(output.iterdir()), [archive])

    def test_failed_input_does_not_publish(self):
        def records():
            yield {"revision": 1}
            raise RuntimeError("record source failed")

        with TemporaryDirectory() as directory:
            output = Path(directory)
            with self.assertRaisesRegex(RuntimeError, "record source failed"):
                write_batch(output, "batch-01", records(), self.password)
            self.assertEqual(list(output.iterdir()), [])
