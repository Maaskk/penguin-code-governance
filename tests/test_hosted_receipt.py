import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from copy import deepcopy
from contextlib import closing

from app.hosted_receipt import export_receipt, project
from app.workspace_handoff import canonical
from app.hosted_budget import GROQ_MODEL


class HostedReceiptTest(unittest.TestCase):
    def setUp(self):
        self.inv = {"status": "evidence_ready", "commit": "a"*40,
                    "binding": {"source": "src/A.java", "sink_line": 7},
                    "evidence": {"configuration": {"id": "b"*64, "text": "private fixture text"}}}
        self.contract = {"mode": "hosted", "model": GROQ_MODEL, "repository": "team/repo",
                         "input": hashlib.sha256(json.dumps(self.inv, sort_keys=True).encode()).hexdigest(),
                         "budget": ["/private/fixture", 1], "hashes": {"claim_agent.py": "c"*64},
                         "policy_id": "local-v1", "checkout": "/private/checkout"}
        self.state = {"mode": "hosted", "model": GROQ_MODEL, "provider": "groq", "commit": "a"*40,
                      "run_id": "hosted-0", "review_required": True, "status": "needs_review",
                      "decision_steps": 1, "model_attempts": 1, "model_responses": 1, "claims": {},
                      "events": [{"event": "decision_reserved", "step": 1}, {"event": "review_requested"}]}
        self.rows = [("d"*64, "completed", 4096, 95, 12)]

    def make(self):
        return project(self.contract, self.state, self.inv, GROQ_MODEL, 1, self.rows)

    def test_abstention_and_redaction(self):
        receipt = self.make()
        p = receipt["payload"]
        self.assertEqual(p["selected_action"], "stop")
        self.assertEqual(p["tool_executions"], 0)
        self.assertEqual(p["usage"]["total_tokens"], 107)
        self.assertEqual(p["status"], "needs_review")
        self.assertTrue(p["review_required"])
        self.assertNotIn("private fixture text", json.dumps(receipt))
        self.assertNotIn("/private/", json.dumps(receipt))
        self.assertEqual(receipt["sha256"], hashlib.sha256(canonical(p)).hexdigest())

    def test_tool_evidence(self):
        self.state["status"] = "paused"
        self.state["claims"] = {"verify_flow": {"status": "supported", "citation_ids": ["b"*64]}}
        self.state["events"][1:] = [{"event": "tool_selected", "tool": "verify_flow"},
                                    {"event": "tool_result", "tool": "verify_flow", "status": "supported"}]
        self.assertEqual(self.make()["payload"]["tool_executions"], 1)
        self.state["claims"]["verify_flow"]["citation_ids"] = ["e"*64]
        with self.assertRaises(ValueError):
            self.make()

    def test_reject_unknown_usage_and_shared_ledger(self):
        original = self.rows[:]
        for rows in ([], original*2, [("d"*64, "failed", 4096, None, None)],
                     [("d"*64, "completed", 4096, 95, 51)]):
            self.rows = rows
            with self.assertRaises(ValueError):
                self.make()

    def test_reject_changed_scope_and_false_trace(self):
        original = deepcopy(self.state)
        self.state["commit"] = "e"*40
        with self.assertRaises(ValueError):
            self.make()
        self.state = original
        self.state["status"] = "claims_supported"
        with self.assertRaises(ValueError):
            self.make()

    def test_read_only_database_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp)/"agent.sqlite", Path(tmp)/"budget.sqlite"
            self.contract["budget"][0] = str(b)
            with closing(sqlite3.connect(a)) as db, db:
                db.execute("CREATE TABLE claim_runs(id TEXT, contract TEXT, state TEXT)")
                db.execute("INSERT INTO claim_runs VALUES(?,?,?)", ("hosted-0", json.dumps(self.contract), json.dumps(self.state)))
            with closing(sqlite3.connect(b)) as db, db:
                db.execute("CREATE TABLE budget(id INTEGER, model TEXT, request_limit INTEGER)")
                db.execute("INSERT INTO budget VALUES(1,?,1)", (GROQ_MODEL,))
                db.execute("CREATE TABLE requests(id INTEGER, digest TEXT,status TEXT,reserved_tokens INTEGER,prompt_tokens INTEGER,completion_tokens INTEGER)")
                db.execute("INSERT INTO requests VALUES(1,?,?,?,?,?)", self.rows[0])
            before = (a.read_bytes(), b.read_bytes())
            self.assertEqual(export_receipt(a, b, "hosted-0", self.inv), self.make())
            self.assertEqual(before, (a.read_bytes(), b.read_bytes()))
            with self.assertRaises(ValueError):
                export_receipt(a, a, "hosted-0", self.inv)
