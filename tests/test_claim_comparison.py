import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from copy import deepcopy
from pathlib import Path

from app.claim_comparison import compare, read_comparison
from app.hosted_receipt import project
from app.hosted_budget import GROQ_MODEL


class ClaimComparisonTest(unittest.TestCase):
    def setUp(self):
        inv = {"status": "evidence_ready", "commit": "a"*40,
               "binding": {"source": "src/A.java", "sink_line": 7},
               "evidence": {"configuration": {"id": "b"*64}}}
        hosted_contract = {"mode": "hosted", "model": GROQ_MODEL,
                           "repository": "team/repo", "budget": ["/fixture", 1],
                           "policy_id": "evidence-first-v2",
                           "input": hashlib.sha256(json.dumps(inv, sort_keys=True).encode()).hexdigest(),
                           "hashes": {"claim_agent.py": "c"*64}}
        hosted_state = {"mode": "hosted", "model": GROQ_MODEL, "provider": "groq",
                        "commit": inv["commit"], "run_id": "hosted-0",
                        "review_required": True, "status": "needs_review",
                        "decision_steps": 1, "model_attempts": 1, "model_responses": 1,
                        "claims": {}, "events": [{"event": "decision_reserved", "step": 1},
                                                  {"event": "review_requested"}]}
        self.receipt = project(hosted_contract, hosted_state, inv, GROQ_MODEL, 1,
                               [("d"*64, "completed", 4096, 141, 17)])
        self.contract = dict(hosted_contract, mode="deterministic", model=None,
                             budget=None, policy_id="local-v1")
        self.control = dict(hosted_state, mode="deterministic", run_id="deterministic-0",
                            status="claims_supported", decision_steps=2, model_attempts=0,
                            model_responses=0, claims={}, events=[])
        for i, tool in enumerate(("verify_resource", "verify_flow"), 1):
            self.control["claims"][tool] = dict(status="supported", citation_ids=["b"*64],
                                                review_required=True)
            self.control["events"].extend([dict(step=i, event="decision_reserved"),
                                           dict(event="tool_selected", tool=tool),
                                           dict(event="tool_result", tool=tool, status="supported")])

    def test_abstention_vs_two_supported(self):
        report = compare(self.receipt, self.contract, self.control)
        self.assertEqual(report["hosted"]["total_tokens"], 158)
        self.assertEqual(report["hosted"]["tool_executions"], 0)
        self.assertEqual(report["control"]["claim_status_counts"]["supported"], 2)
        self.assertTrue(report["review_required"])

    def test_scope_and_runtime_mismatch(self):
        for field, value in (("input", "f"*64), ("repository", "other/repo"),
                             ("hashes", {}), ("policy_id", "other")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                compare(self.receipt, dict(self.contract, **{field: value}), self.control)

    def test_invalid_control_trace_and_citation(self):
        for kind in ("trace", "citation", "count", "status", "commit"):
            control = deepcopy(self.control)
            if kind == "trace":
                control["events"].pop()
            elif kind == "citation":
                control["claims"]["verify_flow"]["citation_ids"] = ["f"*64]
            elif kind == "count":
                control["model_attempts"] = 1
            elif kind == "status":
                control["status"] = "needs_review"
            else:
                control["commit"] = "f"*40
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                compare(self.receipt, self.contract, control)

    def test_contradiction_not_counted_supported(self):
        self.control["claims"]["verify_flow"]["status"] = "contradicted"
        self.control["events"][-1]["status"] = "contradicted"
        self.control["status"] = "claim_contradicted"
        result = compare(self.receipt, self.contract, self.control)
        self.assertEqual(result["control"]["claim_status_counts"]["contradicted"], 1)
        self.assertEqual(result["control"]["claim_status_counts"]["supported"], 1)

    def test_read_only_checkpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            receipt, database = root/"receipt.json", root/"control.sqlite"
            receipt.write_text(json.dumps(self.receipt))
            with closing(sqlite3.connect(database)) as db, db:
                db.execute("CREATE TABLE claim_runs(id TEXT, contract TEXT, state TEXT)")
                db.execute("INSERT INTO claim_runs VALUES(?,?,?)",
                           ("deterministic-0", json.dumps(self.contract), json.dumps(self.control)))
            before = database.read_bytes()
            self.assertEqual(read_comparison(receipt, database),
                             compare(self.receipt, self.contract, self.control))
            self.assertEqual(database.read_bytes(), before)

    def test_bad_hosted_digest(self):
        self.receipt["sha256"] = "f"*64
        with self.assertRaises(ValueError):
            compare(self.receipt, self.contract, self.control)
