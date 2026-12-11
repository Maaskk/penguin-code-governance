import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from benchmark.release_rehearsal import copy_sources, stage, verify_stage, rehearse, REQUIRED

FILES = ["deploy/" + n for n in sorted(REQUIRED)]
DOCKERFILE = "FROM python:3.12-slim\nCOPY " + " ".join(FILES) + " ./\n"
SHA = "a" * 40


class RehearsalTest(unittest.TestCase):
    def test_copy_inventory(self):
        self.assertEqual(copy_sources(DOCKERFILE), FILES)
        self.assertEqual(copy_sources(DOCKERFILE.replace("COPY ", "COPY --chmod=0644 ")), FILES)
        with self.assertRaises(ValueError):
            copy_sources(DOCKERFILE.replace("COPY ", "COPY --chmod=0777 "))

    def test_reject_unsupported_copy_and_collisions(self):
        for bad in (DOCKERFILE + "COPY app/other.py ./\n",
                    DOCKERFILE.replace("COPY ", "COPY --from=builder "),
                    DOCKERFILE.replace("./\n", "/app/\n"),
                    DOCKERFILE.replace("deploy/server.py", "../server.py"),
                    DOCKERFILE.replace(" ./", " app/server.py ./"),
                    DOCKERFILE.replace("deploy/server.py ", ""),
                    DOCKERFILE + "ADD https://example.invalid/a ./\n"):
            with self.subTest(dockerfile=bad), self.assertRaises(ValueError):
                copy_sources(bad)

    def test_stage_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest=Path(tmp)/"payload"
            with patch("benchmark.release_rehearsal.git",return_value=b"commit\n"), \
                 patch("benchmark.release_rehearsal.blob",side_effect=lambda r,c,p: (
                    DOCKERFILE.encode() if p=="deploy/Dockerfile" else p.encode())):
                manifest=stage(Path(tmp),SHA,dest)
            verify_stage(dest,manifest)
            self.assertEqual(len(manifest["files"]),len(FILES))
            (dest/"server.py").write_text("tampered")
            with self.assertRaises(ValueError):
                verify_stage(dest,manifest)

    def test_stage_rejects_unexpected_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest=Path(tmp)/"payload"
            with patch("benchmark.release_rehearsal.git",return_value=b"commit\n"), \
                 patch("benchmark.release_rehearsal.blob",side_effect=lambda r,c,p: (
                    DOCKERFILE.encode() if p=="deploy/Dockerfile" else p.encode())):
                manifest=stage(Path(tmp),SHA,dest)
            (dest/"extra.py").touch()
            with self.assertRaises(ValueError):
                verify_stage(dest,manifest)

    def test_same_revision_is_not_rollback(self):
        with self.assertRaises(ValueError):
            rehearse(None,None,SHA,previous=SHA)
