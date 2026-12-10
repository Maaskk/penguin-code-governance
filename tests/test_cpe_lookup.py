import tempfile
from pathlib import Path
import unittest
from app.cpe_snapshot import ingest, sha_file
from app.cpe_lookup import CpeLookup
from test_cpe_snapshot import feeds, NAME


class CpeLookupTest(unittest.TestCase):
    def test_exact_read_and_digest_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "snapshot.sqlite"
            ingest(path, feeds(root), "a" * 64)
            digest = sha_file(path)
            lookup = CpeLookup(path, database_sha256=digest, catalog_snapshot="a" * 64)
            result = lookup.matches(NAME)
            self.assertEqual(result["total"], 1)
            self.assertEqual(
                result["items"][0]["relationship"], "declared_exact_dictionary_id"
            )
            self.assertEqual(
                lookup.matches(NAME.replace("service", "other"))["total"], 0
            )
            self.assertEqual(sha_file(path), digest)
            with self.assertRaises(ValueError):
                CpeLookup(path, database_sha256="0" * 64, catalog_snapshot="a" * 64)
            with self.assertRaises(ValueError):
                other = CpeLookup(
                    path, database_sha256=digest, catalog_snapshot="b" * 64
                )
