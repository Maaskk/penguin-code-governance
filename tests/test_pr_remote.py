import copy
import io
import json
import unittest
from unittest.mock import patch

from app.pr_remote import (HOST, API_VERSION, MAX_BODY, RemotePRCheckError,
                           scope, match_current, fetch_current, check_current, probe)

PR = {"repo": "team/repo", "number": 7, "pr_id": 111, "repository_id": 21,
      "base_tip": "a" * 40, "head": "b" * 40, "draft": False,
      "merge_base": "c" * 40}
DOSSIER = {"schema": "appsec.pr-review-dossier.v1", "pr": PR}


def document():
    repo = {"id": 21, "full_name": "team/repo"}
    return {"id": 111, "number": 7, "state": "open", "draft": False,
            "base": {"repo": dict(repo), "sha": PR["base_tip"]},
            "head": {"repo": dict(repo), "sha": PR["head"]},
            "title": "PRIVATE_TITLE", "body": "PRIVATE_BODY"}


class Response(io.BytesIO):
    def __init__(self, data, status=200, headers=None):
        super().__init__(data)
        self.status = status
        self.headers = {"Content-Type": "application/json", **(headers or {})}

    def getheader(self, name):
        return self.headers.get(name)


class RemotePRTest(unittest.TestCase):
    def test_exact_identity_and_minimal_output(self):
        with patch("app.pr_remote.fetch_current", return_value=document()) as fetch:
            result = check_current(DOSSIER, "fixture-token")
        fetch.assert_called_once_with(scope(PR), "fixture-token")
        self.assertEqual(result["status"], "matched_at_check")
        self.assertEqual(result["pr"], scope(PR))
        self.assertFalse(result["remote_attestation"])
        self.assertFalse(result["production_approved"])
        self.assertNotIn("PRIVATE", str(result))
        self.assertNotIn("fixture-token", str(result))

    def test_live_probe_uses_one_read_and_rejects_stale_head(self):
        with patch("app.pr_remote.fetch_current", return_value=document()) as fetch:
            result = probe(PR, "fixture-token")
        fetch.assert_called_once_with(scope(PR), "fixture-token")
        self.assertEqual(result["status"], "live_read_verified")
        self.assertEqual(result["remote_reads"], 1)
        self.assertEqual(result["external_writes"], 0)
        self.assertTrue(result["stale_head_rejected_against_live_response"])
        self.assertNotIn("PRIVATE", str(result))
        self.assertNotIn("fixture-token", str(result))

    def test_probe_refuses_moved_pr(self):
        doc = document()
        doc["head"]["sha"] = "d" * 40
        with patch("app.pr_remote.fetch_current", return_value=doc):
            with self.assertRaises(RemotePRCheckError):
                probe(PR)

    def test_changed_identity_state_and_draft(self):
        for field, value in (("state", "closed"), ("draft", True), ("id", 112),
                             ("number", 8), ("id", True), ("draft", 0)):
            with self.subTest(field=field, value=value):
                with self.assertRaises(RemotePRCheckError):
                    match_current(PR, dict(document(), **{field: value}))
        for side in ("base", "head"):
            for key, value in (("sha", "d" * 40), ("repo", None),
                               ("repo", {"id": 22, "full_name": PR["repo"]}),
                               ("repo", {"id": 21, "full_name": "other/repo"})):
                with self.subTest(side=side, key=key, value=value):
                    doc = document()
                    doc[side][key] = value
                    with self.assertRaises(RemotePRCheckError):
                        match_current(PR, doc)

    def test_invalid_scope_no_network(self):
        with patch("app.pr_remote.http.client.HTTPSConnection") as connect:
            for bad in ("../repo", "team/..", "team/repo?x=y", "team/repo/extra",
                        "https://example.org", "team/repo\n"):
                with self.assertRaises(RemotePRCheckError):
                    fetch_current(dict(PR, repo=bad))
            with self.assertRaises(RemotePRCheckError):
                fetch_current(PR, "token\r\nHeader: injection")
            with self.assertRaises(RemotePRCheckError):
                fetch_current(dict(PR, number=True))
            connect.assert_not_called()

    def transport(self, response):
        context = patch("app.pr_remote.http.client.HTTPSConnection")
        connect = context.start()
        self.addCleanup(context.stop)
        client = connect.return_value
        client.getresponse.return_value = response
        return connect, client

    def test_fixed_endpoint_read_only_and_tls(self):
        raw = json.dumps(document()).encode()
        connect, client = self.transport(Response(raw, headers={"Content-Length": str(len(raw))}))
        self.assertEqual(match_current(PR, fetch_current(PR, "fixture-token")), scope(PR))
        self.assertEqual(connect.call_args.args, (HOST, 443))
        self.assertTrue(connect.call_args.kwargs["context"].check_hostname)
        args, kwargs = client.request.call_args
        self.assertEqual(args, ("GET", "/repos/team/repo/pulls/7"))
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer fixture-token")
        self.assertEqual(kwargs["headers"]["X-GitHub-Api-Version"], API_VERSION)
        client.close.assert_called_once()

    def test_redirect_rate_limit_and_errors_not_followed_or_disclosed(self):
        for status in (301, 302, 401, 403, 404, 429, 500):
            with self.subTest(status=status):
                with patch("app.pr_remote.http.client.HTTPSConnection") as connect:
                    client = connect.return_value
                    client.getresponse.return_value = Response(b"PRIVATE_TOKEN", status,
                        {"Location": "https://example.invalid"})
                    with self.assertRaises(RemotePRCheckError) as err:
                        fetch_current(PR)
                    self.assertNotIn("PRIVATE", str(err.exception))
                    self.assertEqual(client.request.call_count, 1)
                    client.close.assert_called_once()

    def test_malformed_and_oversized_response_rejected(self):
        for raw, headers in (
            (b"{}", {"Content-Length": str(MAX_BODY + 1)}),
            (b"x" * (MAX_BODY + 1), {}),
            (b"{}", {"Content-Length": "100"}),
            (b"{}", {"Content-Encoding": "gzip"}),
            (b"{}", {"Content-Type": "text/html"}),
            (b'{"id":1,"id":2}', {}),
            (b"invalid PRIVATE_BODY", {}),
        ):
            with self.subTest(headers=headers, size=len(raw)):
                with patch("app.pr_remote.http.client.HTTPSConnection") as connect:
                    connect.return_value.getresponse.return_value = Response(raw, headers=headers)
                    with self.assertRaises(RemotePRCheckError) as err:
                        fetch_current(PR)
                    self.assertNotIn("PRIVATE", str(err.exception))

    def test_transport_failure_redacted(self):
        with patch("app.pr_remote.http.client.HTTPSConnection") as connect:
            connect.return_value.request.side_effect = OSError("PRIVATE_TOKEN")
            with self.assertRaises(RemotePRCheckError) as err:
                fetch_current(PR)
            self.assertNotIn("PRIVATE", str(err.exception))
            connect.return_value.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
