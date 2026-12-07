import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from app.config_investigation import ConfigScope, investigate_binding
from app.java_flow_claims import compiled_verifier, verify_java_flow


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK required for real AST tests")
class JavaFlowClaimTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        context = compiled_verifier()
        cls.command = context.__enter__()
        cls.addClassCleanup(context.__exit__, None, None, None)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.root / "resources").mkdir()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args])

    def case(self, *, key="algorithm", lookup="algorithm", resource="a.properties",
             intermediate=(), sink="algorithm", nested=False, multiline=False,
             imports=False, extra=(), resource_root="resources"):
        prefix = ["package p;"]
        if imports:
            prefix += ["import java.util.Properties;", "import java.security.MessageDigest;"]
        props_type = "Properties" if imports else "java.util.Properties"
        digest_type = "MessageDigest" if imports else "java.security.MessageDigest"
        code = prefix + list(extra) + ["class A {", "void run() throws Exception {",
                                      f"{props_type} props = new {props_type}();"]
        load = len(code) + 1
        if multiline:
            code += ["props.load(", f'this.getClass().getClassLoader().getResourceAsStream("{resource}"));']
        else:
            code += [f'props.load(getClass().getClassLoader().getResourceAsStream("{resource}"));']
        read = len(code) + 1
        code += [f'String algorithm = props.getProperty("{lookup}", "SHA-256");', *intermediate]
        if nested:
            code += ["if (true) {"]
        sink_line = len(code) + 1
        code += [f"{digest_type} md = {digest_type}.getInstance({sink});"]
        if nested:
            code += ["}"]
        code += ["}", "}"]
        (self.root / "A.java").write_text("\n".join(code) + "\n")
        content = b"algorithm=MD5\nother=SHA-256\n"
        (self.root / "resources/a.properties").write_bytes(content)
        self.git("add", "A.java", "resources")
        self.git("commit", "--allow-empty", "-qm", "fixture")
        commit = self.git("rev-parse", "HEAD").decode().strip()
        artifact = self.root / "bindings.tsv"
        row = ["A.java", str(sink_line), str(load), str(read), "resources/a.properties",
               hashlib.sha256(content).hexdigest(), key, "weak_digest_candidate"]
        artifact.write_text("\t".join(row) + "\n")
        scope = ConfigScope(commit, hashlib.sha256(artifact.read_bytes()).hexdigest(),
                            frozenset({"A.java"}), {"resources/a.properties": (1, 2)})
        investigation = investigate_binding(self.root, scope, artifact, 0)
        return investigation, verify_java_flow(self.root, investigation, resource_root, self.command)

    def test_direct_multiline_imported_and_qualified(self):
        for kwargs in ({}, {"multiline": True}, {"imports": True}):
            with self.subTest(kwargs=kwargs):
                _, result = self.case(**kwargs)
                self.assertEqual(result["status"], "supported")
                self.assertEqual(len(result["citation_ids"]), 2)
                self.assertTrue(result["review_required"])

    def test_aliases_and_literal_overwrites(self):
        _, result = self.case(intermediate=("String alias = algorithm;",), sink="alias")
        self.assertEqual(result["status"], "supported")
        _, result = self.case(intermediate=('algorithm = "SHA-256";',))
        self.assertEqual(result["reason"], "independent_literal_at_sink")
        _, result = self.case(intermediate=('String alias = "MD5";',), sink="alias")
        self.assertEqual(result["status"], "contradicted")
        _, result = self.case(sink='"MD5"')
        self.assertEqual(result["status"], "contradicted")

    def test_wrong_key_or_resource(self):
        _, result = self.case(lookup="other")
        self.assertEqual(result["reason"], "property_key_mismatch")
        self.assertEqual(result["status"], "contradicted")
        _, result = self.case(resource="other.properties")
        self.assertEqual(result["reason"], "resource_path_mismatch")

    def test_control_flow_and_unknown_values(self):
        for kwargs in ({"nested": True}, {"intermediate": ("observe();",)},
                       {"intermediate": ("algorithm = unknown();",)}, {"sink": "other"}):
            with self.subTest(kwargs=kwargs):
                _, result = self.case(**kwargs)
                self.assertEqual(result["status"], "insufficient_evidence")

    def test_comments_not_treated_as_mutations(self):
        _, result = self.case(intermediate=('// algorithm = "SHA-256";',))
        self.assertEqual(result["status"], "supported")

    def test_invalid_metadata_and_evidence(self):
        investigation, _ = self.case()
        investigation["evidence"]["source-flow"]["text"] = "forged"
        result = verify_java_flow(self.root, investigation, "resources", self.command)
        self.assertEqual(result["reason"], "flow_citation_invalid")
        investigation, _ = self.case()
        investigation["binding"]["sink_line"] = 999
        self.assertEqual(verify_java_flow(self.root, investigation, "resources", self.command)["status"],
                         "insufficient_evidence")
        investigation, _ = self.case(resource_root="outside")
        self.assertEqual(verify_java_flow(self.root, investigation, "outside", self.command)["status"],
                         "insufficient_evidence")

    def test_obvious_name_shadowing_abstains(self):
        _, result = self.case(extra=("class MessageDigest {}",))
        self.assertEqual(result["reason"], "possible_name_shadowing")
        _, result = self.case(intermediate=("String java = algorithm;",))
        self.assertEqual(result["status"], "insufficient_evidence")

    def test_worktree_changes_do_not_change_witness(self):
        investigation, before = self.case()
        (self.root / "A.java").write_text("class A {}\n")
        self.assertEqual(verify_java_flow(self.root, investigation, "resources", self.command), before)


if __name__ == "__main__":
    unittest.main()
