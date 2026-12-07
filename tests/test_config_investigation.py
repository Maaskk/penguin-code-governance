import hashlib
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from app.config_investigation import ConfigBindingError, ConfigScope, investigate_binding


class ConfigInvestigationTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.root / "A.java").write_text('load();\nread();\ndigest();\n')
        self.resource = self.root / "a.properties"
        self.resource.write_text('algorithm=MD5\n')
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()
        self.artifact = self.root / "bindings.tsv"
        self.fields = ["A.java", "3", "1", "2", "a.properties",
                       hashlib.sha256(self.resource.read_bytes()).hexdigest(),
                       "algorithm", "weak_digest_candidate"]
        self.write_artifact()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args])

    def write_artifact(self):
        raw = ("\t".join(self.fields) + "\n").encode()
        self.artifact.write_bytes(raw)
        self.scope = ConfigScope(self.commit, hashlib.sha256(raw).hexdigest(),
                                 frozenset({"A.java"}), {"a.properties": (1, 1)})

    def run_case(self, scope=None, row=0):
        return investigate_binding(self.root, scope or self.scope, self.artifact, row)

    def test_source_and_resource_citations(self):
        result = self.run_case()
        self.assertEqual(result["status"], "evidence_ready")
        self.assertEqual(result["evidence"]["source-flow"]["text"], "load();\nread();\ndigest();")
        self.assertEqual(result["evidence"]["configuration"]["text"], "algorithm=MD5")
        self.assertEqual(result["binding"]["analyzer_classification"], "weak_digest_candidate")
        self.assertTrue(result["review_required"])

    def test_modified_worktree_does_not_change_citations(self):
        self.resource.write_text('algorithm=SHA-256\n')
        self.assertEqual(self.run_case()["evidence"]["configuration"]["text"], "algorithm=MD5")

    def test_resource_digest_mismatch(self):
        self.fields[5] = "0" * 64
        self.write_artifact()
        with self.assertRaisesRegex(ConfigBindingError, "Resource digest"):
            self.run_case()

    def test_artifact_tamper_and_scope(self):
        for scope in (replace(self.scope, sources=frozenset()), replace(self.scope, resources={})):
            with self.assertRaisesRegex(ConfigBindingError, "outside authorized scope"):
                self.run_case(scope)
        self.artifact.write_bytes(self.artifact.read_bytes() + b"\n")
        with self.assertRaisesRegex(ConfigBindingError, "digest mismatch"):
            self.run_case()

    def test_missing_key_and_source_line(self):
        self.fields[6] = "unknown"
        self.write_artifact()
        self.assertEqual(self.run_case()["reason"], "property_key_not_visible")
        self.fields[6] = "algorithm"
        self.fields[1] = "99"
        self.write_artifact()
        self.assertEqual(self.run_case()["status"], "needs_review")

    def test_invalid_rows_and_unsupported_fields(self):
        for row in (-1, True, 1):
            with self.assertRaises(ConfigBindingError):
                self.run_case(row=row)
        original = self.fields.copy()
        for index, value in ((1, "0"), (2, "99"), (6, "bad%GG"), (7, "confirmed")):
            self.fields = original.copy()
            self.fields[index] = value
            self.write_artifact()
            with self.assertRaises(ConfigBindingError):
                self.run_case()

    def test_outside_weak_list_is_not_safe(self):
        self.fields[7] = "outside_weak_list"
        self.write_artifact()
        result = self.run_case()
        self.assertTrue(result["review_required"])
        self.assertNotIn("verdict", result)


if __name__ == "__main__":
    unittest.main()
