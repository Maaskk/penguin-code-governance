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


    def runtime_fixture(self):
        import json
        from benchmark.operational_checkpoint import runtime_evidence
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        root.chmod(0o700)
        path=root/"receipt.json"
        image="sha256:"+"a"*64
        candidate="b"*40
        data={"schema":"appsec.runtime-acceptance.v1","status":"verified","phase":"completed",
              "engine_commit":ACCEPTED,"accepted_tests":212,"accepted_suites":39,
              "source_sha256":"c"*64,"image_id":image,"production_approved":False,
              "service_cutover_performed":False,"model_requests":0,"build_performed":False,
              "smoke":{"schema":"appsec.container-smoke.v1","status":"verified",
                       "engine_commit":ACCEPTED,"image_id":image,"events_before":8,"events_after":9,
                       "actual_http":True,"source_unchanged":True,"cross_scope_denied":True,
                       "viewer_write_denied":True,"stale_edit_rejected":True,"production_approved":False,
                       "downloads":0,"external_writes":0,"files_verified":1}}
        def run(*,payloads=None,dockerfiles=None):
            path.write_text(json.dumps(data))
            path.chmod(0o600)
            with patch("benchmark.operational_checkpoint.accepted_input",
                       return_value=(root,root/"db","c"*64)), \
                 patch("benchmark.operational_checkpoint.blob",
                       side_effect=dockerfiles or [b"same",b"same"]), \
                 patch("benchmark.operational_checkpoint.expected_payload",
                       side_effect=payloads or [{"server.py":"x"},{"server.py":"x"}]):
                return runtime_evidence(root,path,image,candidate,root=root)
        return data,run

    def test_runtime_receipt_reused_only_for_identical_payload(self):
        data,run=self.runtime_fixture()
        result=run()
        self.assertEqual(result["status"],"verified_unchanged_deployment_payload")
        self.assertEqual(result["new_container_runs"],0)
        self.assertFalse(result["production_approved"])

    def test_runtime_receipt_rejects_changed_payload_or_dockerfile(self):
        data,run=self.runtime_fixture()
        with self.assertRaises(ValueError):
            run(payloads=[{"server.py":"x"},{"server.py":"y"}])
        with self.assertRaises(ValueError):
            run(dockerfiles=[b"old",b"new"])

    def test_runtime_receipt_rejects_missing_http_or_mismatched_image(self):
        data,run=self.runtime_fixture()
        data["smoke"]["actual_http"]=False
        with self.assertRaises(ValueError):
            run()
        data["smoke"]["actual_http"]=True
        data["smoke"]["image_id"]="sha256:"+"d"*64
        with self.assertRaises(ValueError):
            run()


    def test_current_build_context_and_label_bind_candidate(self):
        from unittest.mock import Mock
        candidate="b"*40
        sources=["deploy/"+n for n in sorted(REQUIRED)]
        dockerfile=("FROM python:3.12-slim\nCOPY "+" ".join(sources)+" ./\n").encode()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with patch("benchmark.runtime_acceptance.blob",side_effect=lambda r,c,p:
                       dockerfile if p=="deploy/Dockerfile" else p.encode()) as read:
                build_context(root/"context",root,commit=candidate)
            self.assertTrue(all(c.args[1]==candidate for c in read.call_args_list))
            cmd=build_command(["docker"],root/"context",root/"iid",commit=candidate)
            self.assertIn("org.opencontainers.image.revision="+candidate,cmd)
            self.assertNotIn("--tag",cmd)

    def test_current_runtime_consent_precedes_gate_or_docker(self):
        from benchmark.semantic_acceptance import current_runtime
        from unittest.mock import Mock
        docker=Mock()
        with self.assertRaises(ValueError):
            current_runtime(None,None,"a"*40,docker=docker)
        docker.assert_not_called()
