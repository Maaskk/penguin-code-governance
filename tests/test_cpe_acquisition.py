from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from app.cpe_acquisition import acquire, download
from app.cpe_snapshot import MAX_COMPRESSED


class AcquisitionTest(unittest.TestCase):
    def test_arbitrary_url_rejected(self):
        with self.assertRaises(ValueError):
            download("https://example.com/private", Path("unused"), 10, 999999999)

    def test_existing_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                acquire(tmp)

    def test_oversize_meta_stops_before_archive(self):
        def fake_download(url, destination, maximum, deadline):
            self.assertTrue(url.endswith(".meta"))
            destination.write_bytes(
                f"lastModifiedDate:2026-01-01T00:00:00Z\nsize:1\ngzSize:{MAX_COMPRESSED+1}\nsha256:{'a'*64}".encode()
            )

        with tempfile.TemporaryDirectory() as tmp, patch(
            "app.cpe_acquisition.download", fake_download
        ):
            with self.assertRaises(ValueError):
                acquire(Path(tmp) / "new")
            self.assertFalse(list(Path(tmp).rglob("*.tar.gz")))
