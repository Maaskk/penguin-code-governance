"""Portable snapshot fallback checks, executed on Windows and Linux."""

from pathlib import Path
from contextlib import closing
import hashlib
import sqlite3
import tempfile
import unittest
from app.snapshot_session import VerifiedDatabase


class PortableSnapshotTest(unittest.TestCase):
    def make(self, root):
        path = root / "fixture.sqlite"
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE fixture(value)")
        return path

    def test_read_only_two_hashes_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.make(Path(tmp))
            before = path.read_bytes()
            digest = hashlib.sha256(before).hexdigest()
            session = VerifiedDatabase(path, expected_sha256=digest)
            with session:
                self.assertEqual(
                    session.db.execute("SELECT count(*) FROM fixture").fetchone(), (0,)
                )
                with self.assertRaises(sqlite3.OperationalError):
                    session.db.execute("INSERT INTO fixture VALUES(1)")
            self.assertEqual(len(session.hash_pass_seconds), 2)
            self.assertIsNone(session.db)
            self.assertIsNone(session.stream)
            self.assertEqual(path.read_bytes(), before)

    def test_sidecar_directory_and_digest_failure_close(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.make(Path(tmp))
            side = Path(str(path) + "-wal")
            side.mkdir()
            session = VerifiedDatabase(path)
            with self.assertRaises(ValueError):
                session.__enter__()
            side.rmdir()
            session = VerifiedDatabase(path, expected_sha256="f" * 64)
            with self.assertRaises(ValueError):
                session.__enter__()
            self.assertIsNone(session.db)
            self.assertIsNone(session.stream)
