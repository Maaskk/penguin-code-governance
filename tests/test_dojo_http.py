"""Actual loopback HTTP adapter/outbox test against a synthetic protocol server.

Not a live DefectDojo parser or deployment acceptance. Only fixture SARIF bytes
and a dummy local token cross this ephemeral loopback socket.
"""
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

from app.dojo_pilot import pilot
from app.durable_workflow import digest, encode
from app.product_export import project, REPO, TOOLS

TOKEN = "fixture-only-token"
COMMIT = "a" * 40
PRODUCT = 10
ENGAGEMENT = 20


def fixture(job, tool):
    report = {"repo": REPO, "tools": {tool: "complete"},
              "findings": [{"tool": tool, "file": "Example.java" if tool == "pmd" else "demo.py",
                            "rule": "fixture-rule", "line": 1, "severity": "warning"}]}
    raw = encode(project(report, tool))
    return {"repository": REPO, "commit": COMMIT, "receipt": "b" * 64,
            "report_binding": "c" * 64, "tool": tool, "artifact_sha256": digest(raw),
            "expected_test_type": tool + " Scan (SARIF)", "observations": 1}, raw


class ProtocolServer(HTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.posts = []
        self.gets = []
        self.errors = []
        self.tests = {}
        self.history = {}
        self.redirect = False
        self.uncertain = False
        self.bad_scope = False
        self.unexpected_reimport = False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, doc):
        raw = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def authorized(self):
        if self.headers.get("Authorization") != "Token " + TOKEN:
            self.reply(401, {})
            return False
        return True

    def do_GET(self):
        if not self.authorized():
            return
        self.server.gets.append(self.path)
        if self.server.redirect:
            self.send_response(302)
            self.send_header("Location", "/trap/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        m = re.fullmatch(r"/api/v2/(products|engagements|tests|test_types|test_imports)/(\d+)/", self.path)
        if not m:
            self.reply(404, {})
            return
        kind, ident = m.group(1), int(m.group(2))
        rows = {
            "products": {PRODUCT: {"id": PRODUCT, "name": "Synthetic product"}},
            "engagements": {ENGAGEMENT: {"id": ENGAGEMENT, "name": "Synthetic engagement",
                                          "product": 999 if self.server.bad_scope else PRODUCT}},
            "tests": self.server.tests,
            "test_types": {100 + i: {"id": 100 + i, "name": t + " Scan (SARIF)"}
                           for i, t in enumerate(TOOLS)},
            "test_imports": self.server.history}
        row = rows[kind].get(ident)
        self.reply(200 if row is not None else 404, row or {})

    def do_POST(self):
        if not self.authorized():
            return
        try:
            assert self.path in ("/api/v2/import-scan/", "/api/v2/reimport-scan/")
            size = int(self.headers["Content-Length"])
            assert 0 < size < 65536
            content_type = self.headers["Content-Type"]
            assert content_type.startswith("multipart/form-data; boundary=")
            message = BytesParser(policy=policy.default).parsebytes(
                b"Content-Type: " + content_type.encode() + b"\r\nMIME-Version: 1.0\r\n\r\n"
                + self.rfile.read(size))
            assert message.is_multipart()
            fields = {}
            file_data = None
            filename = None
            for part in message.iter_parts():
                key = part.get_param("name", header="content-disposition")
                assert isinstance(key, str) and key not in fields
                if key == "file":
                    assert file_data is None
                    filename = part.get_filename()
                    file_data = part.get_payload(decode=True)
                else:
                    fields[key] = part.get_payload(decode=True).decode("ascii")
            tool = filename.removesuffix(".sarif")
            assert tool in TOOLS and file_data == fixture(None, tool)[1]
            expected = {"scan_type": "SARIF", "minimum_severity": "Info",
                        "verified": "false", "active": "true", "close_old_findings": "false",
                        "close_old_findings_product_scope": "false", "auto_create_context": "false",
                        "do_not_reactivate": "true", "background_import": "false", "commit_hash": COMMIT}
            is_import = self.path.endswith("/import-scan/")
            test = 30 + TOOLS.index(tool)
            if is_import:
                expected.update(engagement=str(ENGAGEMENT), test_title="Penguin synthetic " + tool)
                assert test not in self.server.tests
            else:
                expected["test"] = str(test)
                assert test in self.server.tests
            assert fields == expected
            self.server.posts.append((tool, "import" if is_import else "reimport", digest(file_data)))
            self.server.tests[test] = {"id": test, "engagement": ENGAGEMENT,
                                       "test_type": 100 + TOOLS.index(tool)}
            iid = 1000 + len(self.server.posts)
            action = "N" if is_import else "C" if self.server.unexpected_reimport else "U"
            self.server.history[iid] = {"id": iid, "test": test, "commit_hash": COMMIT,
                                        "type": "import" if is_import else "reimport",
                                        "test_import_finding_action_set": [{"finding": test, "action": action}]}
            if self.server.uncertain:
                self.reply(503, {"error": "synthetic uncertain outcome"})
            else:
                self.reply(201, {"test_id": test, "engagement_id": ENGAGEMENT,
                                 "test_import_id": iid, "background_import": False})
        except Exception as exc:
            self.server.errors.append(type(exc).__name__)
            self.reply(400, {})


class DojoHTTPTest(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.outbox = self.root / "outbox.sqlite"
        self.server = ProtocolServer()
        thread = Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        def stop():
            self.server.shutdown()
            self.server.server_close()
            thread.join(timeout=5)
        self.addCleanup(stop)
        self.base = "http://127.0.0.1:" + str(self.server.server_port)
        p = patch("app.product_dojo.load_fixture", side_effect=fixture)
        p.start()
        self.addCleanup(p.stop)

    def run_pilot(self, **kwargs):
        return pilot(self.root, PRODUCT, "Synthetic product", ENGAGEMENT, "Synthetic engagement",
                     mode="execute", base=self.base, token=TOKEN, outbox=self.outbox,
                     consent=True, **kwargs)

    def test_actual_multipart_three_imports_three_reimports_and_replay(self):
        r = self.run_pilot(reimport=True)
        self.assertEqual(r["status"], "synthetic_lifecycle_verified", r)
        self.assertEqual(r["remote_writes_attempted"], 6)
        self.assertEqual(len(self.server.posts), 6)
        self.assertEqual(self.server.errors, [])
        self.assertEqual(len(self.server.tests), 3)
        self.assertEqual(len(self.server.history), 6)
        self.assertTrue(all(s["replay_zero_writes"] for s in r["steps"]))
        self.assertTrue(all(s["finding_identity_preserved"] for s in r["steps"] if s["operation"]=="reimport"))
        self.assertNotIn(TOKEN, str(r))
        repeated = self.run_pilot(reimport=True)
        self.assertEqual(repeated["status"], "synthetic_lifecycle_verified", repeated)
        self.assertEqual(repeated["remote_writes_attempted"], 0)
        self.assertEqual(len(self.server.posts), 6)

    def test_uncertain_post_stops_and_outbox_blocks_replay(self):
        self.server.uncertain = True
        first = self.run_pilot()
        self.assertEqual(first["status"], "incomplete")
        self.assertEqual(first["remote_writes_attempted"], 1)
        self.assertEqual(len(self.server.posts), 1)
        self.server.uncertain = False
        second = self.run_pilot()
        self.assertEqual(second["status"], "incomplete")
        self.assertEqual(second["remote_writes_attempted"], 0)
        self.assertEqual(len(self.server.posts), 1)

    def test_scope_mismatch_and_redirect_do_not_post(self):
        self.server.bad_scope = True
        r = self.run_pilot()
        self.assertEqual(r["status"], "incomplete")
        self.assertEqual(self.server.posts, [])
        self.server.bad_scope = False
        self.server.redirect = True
        r = self.run_pilot()
        self.assertEqual(r["status"], "incomplete")
        self.assertEqual(self.server.posts, [])
        self.assertNotIn("/trap/", self.server.gets)

    def test_reimport_lifecycle_anomaly_stops_remaining_writes(self):
        self.server.unexpected_reimport = True
        r = self.run_pilot(reimport=True)
        self.assertEqual(r["status"], "incomplete")
        self.assertEqual(len(self.server.posts), 4)
        self.assertEqual(r["steps"][-1]["history"]["status"], "unexpected_lifecycle_actions")


    def audit_fixture(self):
        result=self.run_pilot(reimport=True)
        self.assertEqual(result["status"],"synthetic_lifecycle_verified")
        return {"scope":{"products":{"id":PRODUCT,"name":"Synthetic product"},
                         "engagements":{"id":ENGAGEMENT,"name":"Synthetic engagement"}},
                "accepted_artifacts":[{k:fixture(None,t)[0][k] for k in
                                       ("tool","artifact_sha256","observations")} for t in TOOLS],
                "lifecycle":result}

    def test_receipt_audit_no_http_or_outbox_mutation(self):
        from benchmark.dojo_receipt_audit import lifecycle
        saved=self.audit_fixture()
        counts=(len(self.server.posts),len(self.server.gets))
        before=self.outbox.read_bytes()
        with patch("benchmark.dojo_receipt_audit.load_fixture",side_effect=fixture):
            result=lifecycle(self.root,self.base,saved,self.outbox)
        self.assertEqual(result["history_records"],6)
        self.assertEqual(result["finding_sets_preserved"],3)
        self.assertEqual(self.outbox.read_bytes(),before)
        self.assertEqual((len(self.server.posts),len(self.server.gets)),counts)

    def test_receipt_audit_rejects_same_count_different_finding_set(self):
        from benchmark.dojo_receipt_audit import lifecycle
        saved=self.audit_fixture()
        saved["lifecycle"]["steps"][3]["history"]["action_identity_sha256"]["untouched"]="f"*64
        with patch("benchmark.dojo_receipt_audit.load_fixture",side_effect=fixture):
            with self.assertRaises(ValueError):
                lifecycle(self.root,self.base,saved,self.outbox)
        self.assertEqual(len(self.server.posts),6)

    def test_receipt_audit_rejects_unbound_outbox_row(self):
        from benchmark.dojo_receipt_audit import lifecycle
        import sqlite3
        from contextlib import closing
        saved=self.audit_fixture()
        with closing(sqlite3.connect(self.outbox)) as db, db:
            db.execute("UPDATE sarif_outbox SET plan_sha256=?",("f"*64,))
        with patch("benchmark.dojo_receipt_audit.load_fixture",side_effect=fixture):
            with self.assertRaises(ValueError):
                lifecycle(self.root,self.base,saved,self.outbox)
        self.assertEqual(len(self.server.posts),6)


    def test_auth_history_read_exact_six_without_reimport(self):
        from benchmark.dojo_receipt_audit import authenticated_history
        saved=self.audit_fixture()
        count=len(self.server.gets)
        with patch("benchmark.dojo_receipt_audit.load_fixture",side_effect=fixture):
            result=authenticated_history(self.root,self.base,saved,self.outbox,TOKEN)
        self.assertEqual(result["records"],6)
        self.assertEqual(result["remote_reads"],30)
        self.assertEqual(len(self.server.gets)-count,30)
        self.assertEqual(len(self.server.posts),6)
        self.assertFalse(result["current_finding_lifecycle_claim"])

    def test_auth_history_detects_remote_drift_without_post(self):
        from benchmark.dojo_receipt_audit import authenticated_history
        saved=self.audit_fixture()
        self.server.history[1004]["test_import_finding_action_set"][0]["finding"]=9001
        with patch("benchmark.dojo_receipt_audit.load_fixture",side_effect=fixture):
            with self.assertRaises(ValueError):
                authenticated_history(self.root,self.base,saved,self.outbox,TOKEN)
        self.assertEqual(len(self.server.posts),6)
