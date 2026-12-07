import subprocess
import tempfile
import unittest
from pathlib import Path

from app.source_evidence import EvidenceError, GitEvidence, MAX_BYTES


class SourceEvidenceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.root / "src").mkdir()
        (self.root / "src/A.java").write_text("class A {\n  String key = \"digest\";\n}\n")
        (self.root / "digest.properties").write_text("digest=SHA-256\n")
        (self.root / "link").symlink_to("digest.properties")
        (self.root / "large").write_bytes(b"a" * (MAX_BYTES + 1))
        (self.root / "binary").write_bytes(b"a\x00b")
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()
        self.evidence = GitEvidence(self.root, self.commit)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args])

    def test_exact_source_and_configuration(self):
        a = self.evidence.lookup("src/A.java", 2, 2)
        b = self.evidence.lookup("digest.properties", 1, 1)
        self.assertEqual(a["text"], '  String key = "digest";')
        self.assertEqual(b["text"], "digest=SHA-256")
        self.assertTrue(self.evidence.verify(a))
        self.assertTrue(self.evidence.verify(b))
        self.assertNotEqual(a["id"], b["id"])

    def test_worktree_and_new_commit_do_not_change_old_evidence(self):
        a = self.evidence.lookup("digest.properties", 1, 1)
        (self.root / "digest.properties").write_text("digest=MD5\n")
        self.assertEqual(self.evidence.lookup("digest.properties", 1, 1), a)
        self.git("commit", "-qam", "changed")
        new = GitEvidence(self.root, self.git("rev-parse", "HEAD").decode().strip())
        self.assertTrue(self.evidence.verify(a))
        self.assertFalse(new.verify(a))
        self.assertEqual(new.lookup("digest.properties", 1, 1)["text"], "digest=MD5")

    def test_tampered_citation(self):
        a = self.evidence.lookup("digest.properties", 1, 1)
        for key, value in {"text":"digest=MD5", "sha256":"0"*64, "blob":"0"*40,
                           "id":"fake", "start":True, "end":2, "path":"missing"}.items():
            with self.subTest(key=key):
                self.assertFalse(self.evidence.verify(dict(a, **{key:value})))
        self.assertFalse(self.evidence.verify(dict(a, extra="untrusted")))

    def test_reject_unsafe_or_unsupported_inputs(self):
        for path in ("../digest.properties", "/etc/passwd", "src/../digest.properties",
                     "src//A.java", ":(glob)*", "link", "large", "binary", "src", "missing"):
            with self.subTest(path=path), self.assertRaises(EvidenceError):
                self.evidence.lookup(path, 1, 1)
        for start, end in ((0,1), (2,1), (1,81), (1,2), (True,1)):
            with self.subTest(start=start, end=end), self.assertRaises(EvidenceError):
                self.evidence.lookup("digest.properties", start, end)
        with self.assertRaises(EvidenceError):
            GitEvidence(self.root, "HEAD")


if __name__ == "__main__":
    unittest.main()
