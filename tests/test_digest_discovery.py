import hashlib
from pathlib import Path
import shutil
import tempfile
import unittest

from app.digest_discovery import discover


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK required")
class DigestDiscoveryTest(unittest.TestCase):
    def test_literal_and_unknown_candidates(self):
        source = '''import java.security.MessageDigest;
class A { void run(String alg) throws Exception {
  // MessageDigest.getInstance("MD5");
  String decoy = "MD5";
  MessageDigest.getInstance("MD2");
  MessageDigest.getInstance("SHA-512");
  MessageDigest.getInstance(alg);
  java.security.MessageDigest.getInstance("SHA-1");
}}'''
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "A.java"
            path.write_text(source)
            manifest = [{"file": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}]
            self.assertEqual([(r["line"], r["status"]) for r in discover(root, manifest)],
                             [(5,"weak_literal"),(6,"outside_weak_list"),(7,"unresolved"),(8,"weak_literal")])
            path.write_text(source + "\n")
            with self.assertRaisesRegex(ValueError, "digest"):
                discover(root, manifest)

    def test_missing_import_and_shadowing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "A.java"
            path.write_text('class MessageDigest { void run() { MessageDigest.getInstance("MD2"); }}')
            manifest = [{"file": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}]
            self.assertEqual(discover(root, manifest)[0]["status"], "unresolved")
