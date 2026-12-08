import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from app.config_investigation import ConfigScope, investigate_binding
from app.digest_purpose import baseline_context, compiled_use_probe, observe_digest_use
from app.java_flow_claims import compiled_verifier


@unittest.skipUnless(shutil.which("git") and shutil.which("javac") and shutil.which("java"),
                     "Git and JDK required")
class DigestPurposeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for attr, context in (("flow", compiled_verifier()), ("use", compiled_use_probe())):
            setattr(cls, attr, context.__enter__())
            cls.addClassCleanup(context.__exit__, None, None, None)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.root/"resources").mkdir()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args])

    def case(self, after, value="MD5", classification="weak_digest_candidate"):
        lines = ["class A {", "Object run() throws Exception {",
                 "java.util.Properties props = new java.util.Properties();",
                 'props.load(getClass().getClassLoader().getResourceAsStream("a.properties"));',
                 'String algorithm = props.getProperty("algorithm", "SHA-256");',
                 "java.security.MessageDigest md = java.security.MessageDigest.getInstance(algorithm);",
                 *after, "}", "}"]
        (self.root/"A.java").write_text("\n".join(lines)+"\n")
        raw = ("algorithm="+value+"\n").encode()
        (self.root/"resources/a.properties").write_bytes(raw)
        self.git("add", "A.java", "resources")
        self.git("commit", "--allow-empty", "-qm", "fixture")
        commit = self.git("rev-parse", "HEAD").decode().strip()
        artifact = self.root/"bindings.tsv"
        artifact.write_text("\t".join(["A.java","6","4","5","resources/a.properties",
                                      hashlib.sha256(raw).hexdigest(),"algorithm",classification])+"\n")
        scope = ConfigScope(commit, hashlib.sha256(artifact.read_bytes()).hexdigest(),
                            frozenset({"A.java"}), {"resources/a.properties": (1,1)})
        return investigate_binding(self.root, scope, artifact, 0)

    def baseline(self, investigation):
        return baseline_context(self.root, investigation, "resources", self.flow, self.use)

    def test_real_write_argument(self):
        inv = self.case(["md.update(new byte[1]);", "byte[] result = md.digest();",
                         'writer.write("value=" + encode(result));', "return null;"])
        result = self.baseline(inv)
        self.assertEqual(result["facts"]["baseline_gate"], "baseline_supported")
        self.assertEqual(result["facts"]["digest_use"], "write_named_call_argument")
        cites = result["additional_evidence"]["citations"]
        self.assertEqual([c["start"] for c in cites], [8,9])
        self.assertEqual(result["model_attempts"], 0)
        self.assertEqual(result["A4"]["status"], "insufficient_evidence")

    def test_return_and_other_call(self):
        for usage, expected in (("return result;", "direct_return"),
                                ("consume(result);", "other_call_argument"),
                                ("System.out.println(result);", "print_named_call_argument")):
            with self.subTest(usage=usage):
                inv = self.case(["byte[] result = md.digest();", usage, "return null;"])
                self.assertEqual(observe_digest_use(self.root, inv, self.use)["observation"], expected)

    def test_reassignment_and_nested_use_unresolved(self):
        for use in ("result = new byte[0];", "if (true) { writer.write(result); }",
                    "byte[] alias = result;"):
            with self.subTest(use=use):
                inv = self.case(["byte[] result = md.digest();", use,
                                 "writer.write(result);", "return null;"])
                self.assertEqual(observe_digest_use(self.root, inv, self.use)["observation"],
                                 "digest_call_observed_use_unresolved")

    def test_receiver_escape_and_missing_digest(self):
        for after in (["consume(md);", "byte[] result = md.digest();", "return result;"],
                      ["return null;"]):
            inv = self.case(after)
            self.assertEqual(observe_digest_use(self.root, inv, self.use)["observation"], "unknown")

    def test_contradiction_and_nonweak_gate(self):
        for classification, expected in (("weak_digest_candidate","baseline_contradicted"),
                                         ("outside_weak_list","outside_weak_digest_scope")):
            inv = self.case(["byte[] result = md.digest();", "return result;"],
                            value="SHA-256", classification=classification)
            result = self.baseline(inv)
            self.assertEqual(result["facts"]["baseline_gate"], expected)
            self.assertIsNone(result["additional_evidence"])

    def test_tampered_and_worktree_source(self):
        inv = self.case(["byte[] result = md.digest();", "return result;"])
        before = observe_digest_use(self.root, inv, self.use)
        self.assertEqual(before["observation"], "direct_return")
        (self.root/"A.java").write_text("class A {}\n")
        self.assertEqual(observe_digest_use(self.root, inv, self.use), before)
        inv["evidence"]["source-flow"]["text"] = "forged"
        self.assertEqual(observe_digest_use(self.root, inv, self.use)["observation"], "unknown")

    def test_facts_exclude_source_and_purpose_claim(self):
        inv = self.case(["byte[] result = md.digest();", 'writer.write("SECRET"+encode(result));',
                         "return null;"])
        result = self.baseline(inv)
        self.assertNotIn("SECRET", str(result["facts"]))
        self.assertNotIn("A.java", str(result["facts"]))
        self.assertEqual(result["facts"]["security_purpose"], "unresolved")
        self.assertTrue(result["review_required"])
