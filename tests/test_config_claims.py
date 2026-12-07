import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path

from app.config_claims import verify_config_claim
from app.config_investigation import ConfigScope, investigate_binding


class ConfigClaimTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.root / "A.java").write_text("load();\nread();\ndigest();\n")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args])

    def case(self, content, reported="weak_digest_candidate", lines=None):
        resource = self.root / "a.properties"
        resource.write_bytes(content)
        self.git("add", "A.java", "a.properties")
        self.git("commit", "--allow-empty", "-qm", "fixture")
        commit = self.git("rev-parse", "HEAD").decode().strip()
        artifact = self.root / "bindings.tsv"
        row = ["A.java", "3", "1", "2", "a.properties", hashlib.sha256(content).hexdigest(), "algorithm", reported]
        artifact.write_text("\t".join(row) + "\n")
        scope = ConfigScope(commit, hashlib.sha256(artifact.read_bytes()).hexdigest(),
                            frozenset({"A.java"}), {"a.properties": (1, lines or len(content.splitlines()))})
        return investigate_binding(self.root, scope, artifact, 0)

    def test_weak_and_nonweak_classification(self):
        for value, classification in [(b"MD5", "weak_digest_candidate"), (b"SHA-1", "weak_digest_candidate"),
                                      (b"SHA-256", "outside_weak_list"), (b"Unknown", "outside_weak_list")]:
            result = verify_config_claim(self.root, self.case(b"algorithm=" + value + b"\n", classification))
            self.assertEqual(result["status"], "supported")
            self.assertTrue(result["review_required"])
            self.assertNotIn("verdict", result)

    def test_contradictions_both_directions(self):
        for value, claim in [(b"SHA-256", "weak_digest_candidate"), (b"MD5", "outside_weak_list")]:
            result = verify_config_claim(self.root, self.case(b"algorithm=" + value, claim))
            self.assertEqual(result["status"], "contradicted")

    def test_duplicate_and_partial_resource(self):
        text = b"algorithm=MD5\nalgorithm=SHA-256\n"
        self.assertEqual(verify_config_claim(self.root, self.case(text))["reason"], "duplicate_property")
        self.assertEqual(verify_config_claim(self.root, self.case(text, lines=1))["reason"], "partial_resource")

    def test_unsupported_syntax(self):
        for text in (b"algorithm=MD\\\n5\n", b"algorithm=\\u004dD5\n", b"algorithm=MD5 \n", b"algorithm=MD5\rother=ok\n", b"algorithm=MD5\n# comment\ralgorithm=SHA-256\n"):
            result = verify_config_claim(self.root, self.case(text, lines=len(text.split(b"\n")) - 1))
            self.assertEqual(result["status"], "insufficient_evidence")

    def test_tampered_and_unavailable_evidence(self):
        result = self.case(b"algorithm=MD5\n")
        result["evidence"]["configuration"]["text"] = "algorithm=SHA-256"
        self.assertEqual(verify_config_claim(self.root, result)["reason"], "resource_citation_invalid")
        result["status"] = "paused"
        self.assertEqual(verify_config_claim(self.root, result)["reason"], "incomplete_investigation")

    def test_comments_crlf_and_worktree_edit(self):
        result = self.case(b"# comment\r\nalgorithm : MD5\r\n! other\r\n")
        (self.root / "a.properties").write_text("algorithm=SHA-256\n")
        self.assertEqual(verify_config_claim(self.root, result)["status"], "supported")


if __name__ == "__main__":
    unittest.main()
