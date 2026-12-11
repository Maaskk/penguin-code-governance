"""Run the public CI bootstrap guard against trusted, disposable base fixtures."""
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"


class PublicWorkflowTest(unittest.TestCase):
    def test_bootstrap_uses_the_base_projector_only(self):
        scan = (WORKFLOWS / "scan.yml").read_text()
        guard = scan.split("id: policy\n        run: |\n", 1)[1].split("\n      - name:", 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "base" / "app").mkdir(parents=True)
            head = root / "head" / "app"
            head.mkdir(parents=True)
            projector = head / "ci_status.py"
            projector.write_text("raise RuntimeError('the guard must not execute head code')\n")
            outputs = root / "outputs"
            summary = root / "summary"
            env = dict(os.environ, GITHUB_OUTPUT=str(outputs), GITHUB_STEP_SUMMARY=str(summary))
            base_projector = root / "base" / "app" / "ci_status.py"
            for mode, expected in (("absent",False),("symlink",False),("regular",True)):
                if mode == "symlink":
                    base_projector.symlink_to(projector)
                elif mode == "regular":
                    base_projector.unlink()
                    base_projector.write_text("raise RuntimeError('the guard does not execute code')\n")
                outputs.write_text("")
                subprocess.run(["bash","-c",textwrap.dedent(guard)],cwd=root,env=env,check=True,timeout=10)
                self.assertEqual(outputs.read_text(),f"ready={str(expected).lower()}\n")

    def test_public_workflows_have_no_raw_artifact_path(self):
        scan = (WORKFLOWS / "scan.yml").read_text()
        publish = (WORKFLOWS / "publish.yml").read_text()
        comment = (WORKFLOWS / "comment.yml").read_text()
        self.assertIn("head.repo.id == github.event.repository.id",scan)
        self.assertEqual(scan.count("uses: actions/upload-artifact@"),1)
        self.assertIn("path: status/status.json",scan)
        self.assertNotIn("PENGUIN_ENABLE_LEGACY",scan+publish)
        self.assertNotIn("workflow_run:",publish)
        self.assertNotIn("secrets.",publish)
        self.assertNotIn("listWorkflowRunArtifacts",comment)
        self.assertNotIn("actions/checkout",comment)

    def test_privileged_comment_uses_workflow_status_and_current_identity(self):
        import shutil
        node=shutil.which("node")
        if not node:
            self.skipTest("Node.js required for the GitHub script fixture")
        subprocess.run([node,ROOT/"tests"/"rc_comment_fixture.cjs",WORKFLOWS/"comment.yml"],
                       check=True,timeout=15)
