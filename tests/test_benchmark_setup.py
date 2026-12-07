import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from app.benchmark_preflight import check_images
from app import juliet_cohort


class BenchmarkSetupTest(unittest.TestCase):
    def test_docker_missing(self):
        with patch("app.benchmark_preflight.subprocess.run", side_effect=FileNotFoundError) as run:
            self.assertEqual(check_images({"a": "pinned"})["reason"], "docker_unavailable")
            self.assertEqual(run.call_count, 1)

    def test_missing_image_and_no_pull(self):
        with patch("app.benchmark_preflight.subprocess.run", side_effect=[
                subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 1),
                subprocess.CompletedProcess([], 0)]) as run:
            result = check_images({"a": "first", "b": "second"})
            self.assertEqual(result["missing_images"], ["first"])
            self.assertEqual(result["status"], "blocked")
            self.assertEqual([c.args[0][:3] for c in run.call_args_list],
                             [["docker", "info", "--format"], ["docker", "image", "inspect"],
                              ["docker", "image", "inspect"]])

    def test_ready(self):
        with patch("app.benchmark_preflight.subprocess.run", return_value=subprocess.CompletedProcess([], 0)):
            self.assertEqual(check_images({"a": "pinned"})["status"], "ready")

    def test_cohort_selection_and_checksum(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "fixture.zip"
            with zipfile.ZipFile(archive, "w") as out:
                out.writestr("nested/CWE328_example.java", "class A {}")
                out.writestr("nested/CWE327_example.java", "class B {}")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                juliet_cohort.stage(archive, root / "source")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            with patch.object(juliet_cohort, "ARCHIVE_SHA256", digest), patch.object(juliet_cohort, "EXPECTED_FILES", 1):
                result = juliet_cohort.stage(archive, root / "source")
                self.assertEqual([r["file"] for r in result], ["CWE328_example.java"])
                self.assertEqual(result[0]["sha256"], hashlib.sha256(b"class A {}").hexdigest())
                self.assertEqual(list((root / "source").iterdir()), [root / "source/CWE328_example.java"])

    def test_wrong_count_or_duplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "fixture.zip"
            with zipfile.ZipFile(archive, "w") as out:
                out.writestr("one/CWE328_x.java", "class A {}")
                out.writestr("two/CWE328_x.java", "class A {}")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            with patch.object(juliet_cohort, "ARCHIVE_SHA256", digest):
                with self.assertRaisesRegex(ValueError, "Ambiguous"):
                    juliet_cohort.stage(archive, root / "source")
            with zipfile.ZipFile(archive, "w") as out:
                out.writestr("one/CWE328_x.java", "class A {}")
            with patch.object(juliet_cohort, "ARCHIVE_SHA256", hashlib.sha256(archive.read_bytes()).hexdigest()):
                with self.assertRaisesRegex(ValueError, "Expected 51"):
                    juliet_cohort.stage(archive, root / "source")
