import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from app.digest_destination import compiled_receiver_probe, inspect_write_receiver, investigate_destination
from app.digest_purpose import compiled_use_probe
from app.java_flow_claims import compiled_verifier
from app.source_evidence import GitEvidence
from unittest.mock import patch


@unittest.skipUnless(shutil.which("git") and shutil.which("javac") and shutil.which("java"),
                     "Git and JDK required")
class DigestDestinationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        context = compiled_receiver_probe()
        cls.command = context.__enter__()
        cls.addClassCleanup(context.__exit__, None, None, None)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args])

    def case(self, declaration, use="writer.write(result);", between=(), prefix=()):
        lines = [*prefix, "class A {", "void run() throws Exception {",
                 'java.security.MessageDigest md = java.security.MessageDigest.getInstance("MD5");',
                 "byte[] result = md.digest();", declaration, *between, use, "}", "}"]
        sink = len(prefix)+3
        (self.root/"A.java").write_text("\n".join(lines)+"\n")
        self.git("add", "A.java")
        self.git("commit", "--allow-empty", "-qm", "fixture")
        commit = self.git("rev-parse", "HEAD").decode().strip()
        source = GitEvidence(self.root, commit)
        return {"status": "evidence_ready", "commit": commit,
                "binding": {"source": "A.java", "sink_line": sink},
                "evidence": {"anchor": source.lookup("A.java", sink, sink)}}

    def inspect(self, inv):
        return inspect_write_receiver(self.root, inv, self.command)

    def test_file_writer_and_citations(self):
        inv = self.case('java.io.FileWriter writer = new java.io.FileWriter("a");')
        result = self.inspect(inv)
        self.assertEqual(result["observation"], "file_writer_constructor")
        self.assertEqual([c["start"] for c in result["citations"]], [5,6])
        self.assertTrue(all(GitEvidence(self.root, inv["commit"]).verify(c) for c in result["citations"]))

    def test_memory_receiver_and_explicit_import(self):
        for kind, expected in (("StringWriter", "string_writer_constructor"),
                               ("ByteArrayOutputStream", "byte_array_output_stream_constructor")):
            inv = self.case(f"{kind} writer = new {kind}();", prefix=(f"import java.io.{kind};",))
            self.assertEqual(self.inspect(inv)["observation"], expected)

    def test_unknown_receiver_and_reassignment(self):
        for declaration, between in (("Custom writer = new Custom();", ()),
                                     ("java.io.StringWriter writer = new java.io.StringWriter();",
                                      ("writer = unknown();",)),
                                     ("java.io.StringWriter writer = new java.io.StringWriter();",
                                      ("consume(writer);",))):
            inv = self.case(declaration, between=between)
            self.assertEqual(self.inspect(inv)["observation"], "unknown")

    def test_not_a_digest_write(self):
        inv = self.case("java.io.StringWriter writer = new java.io.StringWriter();",
                        use="writer.write(other);")
        self.assertEqual(self.inspect(inv)["observation"], "unknown")

    def test_immutable_and_tampered_anchor(self):
        inv = self.case("java.io.StringWriter writer = new java.io.StringWriter();")
        before = self.inspect(inv)
        (self.root/"A.java").write_text("class A {}\n")
        self.assertEqual(self.inspect(inv), before)
        inv["evidence"]["anchor"]["text"] = "forged"
        self.assertEqual(self.inspect(inv)["observation"], "unknown")

    def test_pipeline_scope_and_citation_join(self):
        inv = self.case("java.io.StringWriter writer = new java.io.StringWriter();")
        source = GitEvidence(self.root, inv["commit"])
        baseline = {"facts": {"baseline_gate": "baseline_supported",
                              "digest_use": "write_named_call_argument",
                              "security_purpose": "unresolved"},
                    "additional_evidence": {"citations": [source.lookup("A.java", 6, 6)]},
                    "A4": {"status": "insufficient_evidence"}, "limitations": []}
        with patch("app.digest_destination.baseline_context", return_value=baseline):
            result = investigate_destination(self.root, inv, "resources", None, None, self.command)
            self.assertEqual(result["facts"]["write_receiver"], "string_writer_constructor")
            self.assertEqual(result["model_attempts"], 0)
            baseline["additional_evidence"]["citations"] = [source.lookup("A.java", 5, 5)]
            result = investigate_destination(self.root, inv, "resources", None, None, self.command)
            self.assertEqual(result["facts"]["write_receiver"], "unknown")
            baseline["facts"]["baseline_gate"] = "baseline_contradicted"
            with patch("app.digest_destination.inspect_write_receiver") as probe:
                result = investigate_destination(self.root, inv, "resources", None, None, self.command)
                probe.assert_not_called()
                self.assertEqual(result["facts"]["write_receiver"], "not_examined")
