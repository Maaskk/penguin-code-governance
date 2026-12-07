from contextlib import closing
import json
import sqlite3
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from app.investigation import Target
from app.investigation_checkpoint import CheckpointError, advance
from app.source_evidence import GitEvidence


class CheckpointTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.root / "A.java").write_text("class A {}\n")
        (self.root / "a.properties").write_text("algorithm=MD5\n")
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()
        self.db = self.root / "checkpoint.sqlite"
        self.targets = [Target("source", "source", "A.java", 1, 1),
                        Target("config", "configuration", "a.properties", 1, 1)]

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args])

    def step(self, **kwargs):
        args = dict(database=self.db, run_id="run1", repository_id="public-fixture",
                    checkout=self.root, commit=self.commit, targets=self.targets)
        args.update(kwargs)
        return advance(**args)

    def test_resume_and_completed_replay(self):
        first = self.step()
        self.assertEqual(first["status"], "paused")
        self.assertEqual(len(first["events"]), 1)
        second = self.step()
        self.assertEqual(second["status"], "evidence_ready")
        self.assertEqual(second["evidence"]["source"], first["evidence"]["source"])
        self.assertEqual(self.step(), second)
        self.assertEqual(len(second["events"]), 2)
        self.assertTrue(second["review_required"])
        self.assertEqual(second["model_requests"], 0)

    def test_contract_change_rejected(self):
        self.step()
        for kwargs in ({"repository_id": "other"}, {"targets": self.targets[::-1]}):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(CheckpointError, "contract changed"):
                self.step(**kwargs)
        self.assertEqual(self.step()["status"], "evidence_ready")

    def test_tampered_citation_rejected(self):
        self.step()
        with closing(sqlite3.connect(self.db)) as db, db:
            raw = db.execute("SELECT citation FROM steps").fetchone()[0]
            citation = json.loads(raw)
            citation["text"] = "forged"
            db.execute("UPDATE steps SET citation=?", (json.dumps(citation),))
        with self.assertRaisesRegex(CheckpointError, "citation invalid"):
            self.step()

    def test_valid_citation_from_wrong_target_rejected(self):
        self.step()
        other = GitEvidence(self.root, self.commit).lookup("a.properties", 1, 1)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE steps SET citation=?", (json.dumps(other),))
        with self.assertRaisesRegex(CheckpointError, "citation invalid"):
            self.step()

    def test_interrupted_lookup_rolls_back(self):
        first = self.step()
        original = GitEvidence.lookup
        def interrupt(source, path, start, end):
            if path == "a.properties":
                raise RuntimeError("simulated interruption")
            return original(source, path, start, end)
        with patch.object(GitEvidence, "lookup", interrupt), self.assertRaises(RuntimeError):
            self.step()
        with closing(sqlite3.connect(self.db)) as db, db:
            self.assertEqual(db.execute("SELECT count(*) FROM steps").fetchone()[0], 1)
        second = self.step()
        self.assertEqual(second["evidence"]["source"], first["evidence"]["source"])
        self.assertEqual(second["status"], "evidence_ready")

    def test_missing_target_and_isolated_execution(self):
        self.targets[1] = Target("config", "configuration", "absent", 1, 1)
        self.step()
        result = self.step()
        self.assertEqual(result["status"], "needs_review")
        self.assertEqual(result["missing_targets"], ["config"])
        self.assertEqual(self.step(), result)
        self.assertEqual(self.step(run_id="run2")["status"], "paused")

    def test_two_concurrent_writers(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self.step(), range(2)))
        self.assertEqual(sorted(r["status"] for r in results), ["evidence_ready", "paused"])
        self.assertEqual(len(self.step()["events"]), 2)


if __name__ == "__main__":
    unittest.main()
