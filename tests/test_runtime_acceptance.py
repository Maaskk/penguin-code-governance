import tempfile
import os
import stat
from pathlib import Path
import unittest
from unittest.mock import patch

from benchmark.runtime_acceptance import execute,build_context,build_command,ACCEPTED,SUITES
from benchmark.release_rehearsal import REQUIRED


class RuntimeAcceptanceTest(unittest.TestCase):
    def test_accepted_suite_inventory(self):
        self.assertEqual(len(SUITES),39)
        self.assertEqual(len(set(SUITES)),39)

    def test_explicit_build_download_consent(self):
        with patch("benchmark.runtime_acceptance.accepted_input") as accepted:
            for options in ({"build":True},{"allow_downloads":True},
                            {"image":"latest"},{"build":True,"allow_downloads":True,"image":"sha256:"+"a"*64}):
                with self.assertRaises(ValueError):
                    execute(Path("unused"),**options)
            accepted.assert_not_called()

    def test_default_does_not_contact_docker(self):
        with patch("benchmark.runtime_acceptance.accepted_input",return_value=(Path("gate"),Path("db"),"a"*64)), \
             patch("benchmark.runtime_acceptance.docker_prefix") as docker:
            r=execute(Path("gate"))
        self.assertEqual(r["status"],"accepted_evidence_verified")
        docker.assert_not_called()

    def test_context_exact_tracked_inputs_only(self):
        sources=["deploy/"+n for n in sorted(REQUIRED)]
        dockerfile=("FROM python:3.12-slim\nCOPY "+" ".join(sources)+" ./\n").encode()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"secret.env").write_text("PRIVATE")
            dest=root/"context"
            with patch("benchmark.runtime_acceptance.blob",side_effect=lambda r,c,p:
                       dockerfile if p=="deploy/Dockerfile" else p.encode()):
                info=build_context(dest,root)
            self.assertEqual(info["files"],len(sources)+1)
            self.assertEqual({str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file()},
                             set(sources)|{"deploy/Dockerfile"})
            self.assertFalse((dest/"secret.env").exists())

    def test_build_command_no_repository_context_or_tag(self):
        c=build_command(["docker","--host","unix:///tmp/docker.sock"],Path("/private/context"),Path("/private/id"))
        self.assertEqual(c[-1],"/private/context")
        self.assertIn("org.opencontainers.image.revision="+ACCEPTED,c)
        self.assertNotIn("--tag",c)
        self.assertNotIn("--build-arg",c)


    def test_private_context_and_nonroot_readable_payload_under_umask(self):
        sources=["deploy/"+n for n in sorted(REQUIRED)]
        dockerfile=("FROM python:3.12-slim\nCOPY "+" ".join(sources)+" ./\n").encode()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            previous=os.umask(0o077)
            try:
                dest=root/"context"
                with patch("benchmark.runtime_acceptance.blob",side_effect=lambda r,c,p:
                           dockerfile if p=="deploy/Dockerfile" else p.encode()):
                    build_context(dest,root)
            finally:
                os.umask(previous)
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode),0o700)
            for p in dest.rglob("*"):
                self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o700 if p.is_dir() else 0o644)
