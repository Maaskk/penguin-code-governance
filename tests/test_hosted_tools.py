import hashlib
import io
import json
import os
from unittest import TestCase
from unittest.mock import Mock, patch
from zipfile import ZipFile

import test_workspace_api as fixture
import hosted_tools
from hosted_tool_contract import REPOSITORY, SCHEMA, WORKFLOW, WORKFLOW_ID


class HostedTools(TestCase):
    def setUp(self):
        fixture.WorkspaceAPI.setUp(self)
        env = patch.dict(os.environ, APPSEC_SESSION_AUTH="1", APPSEC_SESSION_OPERATORS="writer",
                         APPSEC_HOSTED_TOOL_REVISION="a" * 40)
        env.start()
        self.addCleanup(env.stop)
        self.run = 12345
        self.key = "a" * 32
        self.pin = "a" * 40
        self.path = "/api/operations/hosted.start"
        self.account = ("writer", self.password)

    def submit(self, tool="syft", consent=True, key=None, auth=None):
        return self.api.post(self.path, json={"tool": tool, "consent": consent},
                             auth=auth or self.account, headers={"Idempotency-Key": key or self.key})

    def test_operator_and_fixed_input_checks_precede_dispatch(self):
        with patch.object(hosted_tools, "GitHub") as client:
            self.assertEqual(self.submit(auth=("reader", self.password)).status_code, 403)
            self.assertEqual(self.submit(tool="https://example.test").status_code, 422)
            self.assertEqual(self.submit(consent=False).status_code, 422)
            with patch.object(hosted_tools, "credential", return_value=None):
                self.assertEqual(self.submit().status_code, 503)
            client.assert_not_called()

    def test_idempotent_start_and_integrity_bound_artifact(self):
        receipt = self.synthetic_receipt()
        raw = self.archive(receipt)
        artifact = dict(id=8, name=f"penguin-{self.key}-syft", size_in_bytes=len(raw),
                        expired=False, digest="sha256:" + hashlib.sha256(raw).hexdigest())
        run = dict(id=self.run, head_sha=self.pin, event="workflow_dispatch", path=WORKFLOW,
                   workflow_id=WORKFLOW_ID, run_attempt=1, display_title="Penguin public tools " + self.key,
                   repository={"full_name": REPOSITORY}, status="completed", conclusion="success")
        with patch.object(hosted_tools, "credential", return_value="fixture"), patch.object(hosted_tools, "GitHub") as github:
            client = github.return_value
            client.start.return_value = self.run
            started = self.submit()
            self.assertEqual(started.status_code, 202, started.text)
            self.assertEqual(self.submit().json(), started.json())
            self.assertEqual(self.submit(tool="trivy").status_code, 409)
            self.assertEqual(self.submit(key="d" * 32).status_code, 409)
            client.start.assert_called_once_with("syft", self.key, self.pin)
            client.json.side_effect = [run, {"artifacts": [artifact]}]
            client.artifact.return_value = raw
            refreshed = self.api.post("/api/operations/hosted.runs/" + self.key + "/refresh", auth=self.account)
            self.assertEqual(refreshed.status_code, 200, refreshed.text)
            data = refreshed.json()
            self.assertEqual(data["status"], "complete")
            self.assertEqual(data["results"][0]["metrics"], {"components": 3})
            rows = self.api.get("/api/operations/hosted.runs", auth=self.account).json()
            self.assertEqual(rows["runs"][0]["results"], data["results"])

    def test_wrong_digest_scope_and_redirect_rejected(self):
        receipt = self.synthetic_receipt()
        raw = self.archive(receipt)
        with self.assertRaises(hosted_tools.GitHubError):
            hosted_tools.read_artifact(raw, {"digest":"sha256:" + "0" * 64},
                tool="syft", identifier=self.key, pin=self.pin, run=self.run)
        with self.assertRaises(hosted_tools.GitHubError):
            hosted_tools.read_artifact(raw, {"digest":"sha256:" + hashlib.sha256(raw).hexdigest()},
                tool="syft", identifier="b" * 32, pin=self.pin, run=self.run)
        client = hosted_tools.GitHub("fixture")
        with patch.object(hosted_tools, "request_http", return_value=(302, "https://localhost/a", b"")) as request:
            with self.assertRaises(hosted_tools.GitHubError):
                client.artifact(8)
            request.assert_called_once()
        with patch.object(hosted_tools, "request_http", side_effect=[
            (302, "https://productionresultssa14.blob.core.windows.net/a", b""), (200, "", raw)
        ]) as request:
            self.assertEqual(client.artifact(8), raw)
            self.assertNotIn("Authorization", request.call_args.kwargs["headers"])

    def synthetic_receipt(self):
        return dict(schema=SCHEMA, tool="syft", request=self.key, revision=self.pin, run=self.run,
                    status="complete", metrics={"components":3}, artifact_sha256="b" * 64)

    def archive(self, data):
        memory = io.BytesIO()
        with ZipFile(memory, "w") as zipped:
            zipped.writestr("receipt.json", json.dumps(data))
        return memory.getvalue()
