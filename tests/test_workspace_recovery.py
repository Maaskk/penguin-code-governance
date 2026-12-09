import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from app.workspace_recovery import backup, restore, verify, file_identity


class RecoveryTest(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.source = self.root / "source.sqlite"
        db = sqlite3.connect(self.source)
        self.addCleanup(db.close)
        self.db = db
        self.source.chmod(0o600)
        db.executescript("""
            CREATE TABLE reports(id TEXT PRIMARY KEY, body TEXT, published INTEGER);
            CREATE TABLE events(seq INTEGER PRIMARY KEY, run TEXT, finding TEXT, kind TEXT, body TEXT);
            CREATE TABLE users(name TEXT PRIMARY KEY, role TEXT, salt BLOB, digest BLOB);
            CREATE TABLE scopes(name TEXT PRIMARY KEY, repos TEXT);
            CREATE TABLE product_reviews(run TEXT, digest TEXT, body TEXT);
            CREATE TABLE pr_reviews(id TEXT, ordinary_run TEXT, restricted_run TEXT);
            CREATE TABLE future_table(value TEXT);
            INSERT INTO reports VALUES('a','private report',0),('b','restricted report',0);
            INSERT INTO users VALUES('reader','viewer',x'AA',x'BB');
            INSERT INTO scopes VALUES('reader','["team/repo"]');
            INSERT INTO events VALUES(1,'a','case','decision','private reason');
            INSERT INTO product_reviews VALUES('a','receipt','private receipt');
            INSERT INTO pr_reviews VALUES('pr','a','b');
            INSERT INTO future_table VALUES('future content');
        """)
        db.commit()
        self.folder = self.root / "backup"
        self.dest = self.root / "restored.sqlite"

    def test_complete_copy_and_private_permissions(self):
        before = file_identity(self.source)
        manifest = backup(self.source, self.folder)
        self.assertEqual(file_identity(self.source), before)
        self.assertEqual(manifest, verify(self.folder))
        r = restore(self.folder, self.dest)
        self.assertEqual(r["database"], manifest["database"])
        self.assertEqual(r["table_counts"]["events"], 1)
        self.assertEqual(r["table_counts"]["pr_reviews"], 1)
        self.assertFalse(self.dest.stat().st_mode & 0o077)
        self.assertNotIn("private report", str(r))
        with sqlite3.connect(self.dest) as db:
            self.assertEqual(db.execute("SELECT value FROM future_table").fetchone()[0], "future content")
            self.assertEqual(db.execute("SELECT digest FROM users").fetchone()[0], b"\xbb")

    def test_wal_committed_not_uncommitted(self):
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA wal_autocheckpoint=0")
        self.db.execute("INSERT INTO future_table VALUES('committed wal')")
        self.db.commit()
        self.db.execute("INSERT INTO future_table VALUES('uncommitted')")
        backup(self.source, self.folder)
        restore(self.folder, self.dest)
        with sqlite3.connect(self.dest) as db:
            rows = [r[0] for r in db.execute("SELECT value FROM future_table")]
        self.assertIn("committed wal", rows)
        self.assertNotIn("uncommitted", rows)
        self.db.rollback()

    def test_never_overwrite_or_follow_symlink(self):
        backup(self.source, self.folder)
        self.dest.write_text("existing")
        with self.assertRaises(ValueError):
            restore(self.folder, self.dest)
        self.assertEqual(self.dest.read_text(), "existing")
        self.dest.unlink()
        self.dest.symlink_to(self.source)
        with self.assertRaises(ValueError):
            restore(self.folder, self.dest)
        with self.assertRaises(FileExistsError):
            backup(self.source, self.folder)

    def test_corrupted_backup_rejected(self):
        backup(self.source, self.folder)
        with (self.folder / "workspace.sqlite").open("ab") as f:
            f.write(b"tamper")
        with self.assertRaises(ValueError):
            restore(self.folder, self.dest)
        self.assertFalse(self.dest.exists())

    def test_incomplete_and_forged_manifest_rejected(self):
        self.folder.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            verify(self.folder)
        self.folder.rmdir()
        backup(self.source, self.folder)
        m = self.folder / "manifest.json"
        doc = json.loads(m.read_text())
        doc["table_counts"]["reports"] = 999
        m.write_text(json.dumps(doc))
        with self.assertRaises(ValueError):
            verify(self.folder)

    def test_orphan_and_resource_budget_rejected(self):
        self.db.execute("INSERT INTO scopes VALUES('missing','[]')")
        self.db.commit()
        with self.assertRaises(ValueError):
            backup(self.source, self.folder)
        self.assertFalse((self.folder / "manifest.json").exists())
        with patch("app.workspace_recovery.MAX_DB", 1):
            with self.assertRaises(ValueError):
                backup(self.source, self.root / "oversized")

    def test_orphan_event_rejected(self):
        self.db.execute("INSERT INTO events VALUES(2,'missing','case','decision','fixture')")
        self.db.commit()
        with self.assertRaises(ValueError):
            backup(self.source,self.folder)

    def test_submission_and_currentness_references(self):
        self.db.executescript("""
            CREATE TABLE submissions(run TEXT,actor TEXT,token TEXT,digest TEXT,finding TEXT);
            CREATE TABLE pr_currentness(pr_review TEXT,digest TEXT,body TEXT);
            INSERT INTO events VALUES(2,'a','manual','submitted','fixture');
            INSERT INTO submissions VALUES('a','reader','token','digest','manual');
            INSERT INTO pr_currentness VALUES('pr','digest','fixture');
        """)
        self.db.commit()
        m=backup(self.source,self.folder)
        self.assertEqual(m["table_counts"]["submissions"],1)
        self.assertEqual(m["table_counts"]["pr_currentness"],1)
        self.db.execute("UPDATE submissions SET finding='missing'")
        self.db.commit()
        with self.assertRaises(ValueError):
            backup(self.source,self.root/"orphan-submission")
        self.db.execute("UPDATE submissions SET finding='manual'")
        self.db.execute("UPDATE pr_currentness SET pr_review='missing'")
        self.db.commit()
        with self.assertRaises(ValueError):
            backup(self.source,self.root/"orphan-currentness")

    def test_restore_rejects_sidecar_and_public_directory(self):
        backup(self.source, self.folder)
        (self.root / "restored.sqlite-wal").touch()
        with self.assertRaises(ValueError):
            restore(self.folder, self.dest)
        public = self.root / "public"
        public.mkdir(mode=0o755)
        # mkdir applies the gate's restrictive umask; explicitly construct the negative fixture.
        public.chmod(0o755)
        self.assertEqual(public.stat().st_mode & 0o777, 0o755)
        with self.assertRaises(ValueError):
            restore(self.folder, public / "db.sqlite")
