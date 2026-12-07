from contextlib import closing
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from app.config_investigation import ConfigScope, ConfigBindingError
from app.durable_investigation import advance_binding, advance_observation
from app.investigation_checkpoint import CheckpointError
from app.scanner_investigation import ScanScope


class DurableBridgeTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.root / "A.java").write_text("load();\nread();\ndigest();\n")
        resource = b"algorithm=MD5\n"
        (self.root / "a.properties").write_bytes(resource)
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()
        self.db = self.root / "state.db"
        self.tsv = self.root / "bindings.tsv"
        fields = ["A.java", "3", "1", "2", "a.properties", hashlib.sha256(resource).hexdigest(),
                  "algorithm", "weak_digest_candidate"]
        self.tsv.write_text("\t".join(fields) + "\n" + "\t".join(fields) + "\n")
        self.scope = ConfigScope(self.commit, hashlib.sha256(self.tsv.read_bytes()).hexdigest(),
                                 frozenset({"A.java"}), {"a.properties": (1, 1)})

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args])

    def step(self, row=0):
        return advance_binding(self.db, "run", "fixture", self.root, self.scope, self.tsv, row)

    def test_resume_config_and_observation_identity(self):
        first = self.step()
        self.assertEqual(first["status"], "paused")
        with self.assertRaises(CheckpointError):
            self.step(1)
        second = self.step()
        self.assertEqual(second["status"], "evidence_ready")
        self.assertEqual(second["evidence"]["source-flow"], first["evidence"]["source-flow"])
        self.assertEqual(self.step(), second)

    def test_artifact_changes_on_resume(self):
        self.step()
        self.tsv.write_bytes(self.tsv.read_bytes() + b"\n")
        with self.assertRaises(ConfigBindingError):
            self.step()

    def test_scanner_binding(self):
        artifact = self.root / "scan.sarif"
        raw = json.dumps({"runs": [{"tool": {"driver": {"name": "fixture"}},
            "invocations": [{"executionSuccessful": True}], "results": [
            {"ruleId": "r", "message": {"text": "candidate"}, "locations": [
             {"physicalLocation": {"artifactLocation": {"uri": "A.java"}, "region": {"startLine": 3}}}]}]}]}).encode()
        artifact.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        scope = ScanScope(self.commit, "fixture", digest, {"A.java": "A.java"})
        args = (self.db, "scan", "fixture", self.root, scope, artifact, digest + "#/runs/0/results/0", 0)
        result = advance_observation(*args)
        self.assertEqual(result["status"], "evidence_ready")
        self.assertEqual(result["observation"]["line"], 3)
        self.assertEqual(advance_observation(*args), result)

    def test_process_exit_inside_write_transaction(self):
        first = self.step()
        child = '''import os, sys
from pathlib import Path
from app.config_investigation import ConfigScope
from app.durable_investigation import advance_binding
from app.source_evidence import GitEvidence
root, commit, digest = sys.argv[1:]
root = Path(root)
old = GitEvidence.lookup
def lookup(self, path, start, end):
    if path == "a.properties":
        os._exit(73)
    return old(self, path, start, end)
GitEvidence.lookup = lookup
scope = ConfigScope(commit, digest, frozenset({"A.java"}), {"a.properties": (1, 1)})
advance_binding(root / "state.db", "run", "fixture", root, scope, root / "bindings.tsv", 0)
'''
        result = subprocess.run([sys.executable, "-c", child, str(self.root), self.commit,
                                 self.scope.artifact_sha256], cwd=Path(__file__).resolve().parents[1], timeout=20)
        self.assertEqual(result.returncode, 73)
        with closing(sqlite3.connect(self.db)) as db, db:
            self.assertEqual(db.execute("SELECT count(*) FROM steps").fetchone()[0], 1)
        resumed = self.step()
        self.assertEqual(resumed["status"], "evidence_ready")
        self.assertEqual(resumed["evidence"]["source-flow"], first["evidence"]["source-flow"])
        self.assertEqual(len(resumed["events"]), 2)


if __name__ == "__main__":
    unittest.main()
