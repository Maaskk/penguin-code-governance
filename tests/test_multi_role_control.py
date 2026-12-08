import sqlite3
import tempfile
import unittest
from contextlib import closing
from copy import deepcopy
from pathlib import Path

from app.multi_role_control import advance_roles, associate_cases, ingest, project_context, ROLES
from app.durable_workflow import advance

COMMIT = "a"*40
REF = "b"*64
CASE = {"row": 6, "source": "A.java", "sink_line": 10, "classification": "weak_digest_candidate"}


def scan():
    return {"commit": COMMIT, "mode": "archived_scanner_replay", "model_requests": 0,
            "fresh_scanner_runs": 0, "observations": 1, "evidence_ready": 1,
            "results": [{"tool": "semgrep", "rule": "weak-java-digest", "source_ref": "raw",
                         "location_index": 0, "source_path": "A.java", "line": 10,
                         "status": "evidence_ready", "citation_id": REF, "severity": "warning"}]}


def context(case):
    claim = {"status": "supported", "citation_ids": [REF], "review_required": True}
    cite = {"id": "c"*64, "commit": COMMIT, "path": case["source"], "text": "PRIVATE"}
    use = {"observation": "write_named_call_argument", "status": "syntactic_observation",
           "citations": [cite], "review_required": True}
    receiver = dict(use, observation="file_writer_constructor")
    return {"commit": COMMIT, "mode": "deterministic_destination_control", "model_attempts": 0,
            "model_responses": 0, "review_required": True, "A4": {"status": "insufficient_evidence"},
            "facts": {"resource_claim": "supported", "flow_claim": "supported",
                      "baseline_gate": "baseline_supported", "digest_use": use["observation"],
                      "security_purpose": "unresolved", "write_receiver": receiver["observation"]},
            "baseline_context": {"commit": COMMIT, "mode": "deterministic_baseline_context",
                                 "baseline": {"verify_resource": dict(claim, resource_classification="weak_digest_candidate"),
                                              "verify_flow": claim}, "additional_evidence": use},
            "receiver_evidence": receiver}


class MultiRoleControlTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name)/"roles.sqlite"
        self.cases = [dict(CASE), dict(CASE, row=8, source="B.java")]
        self.contract = {"schema": "appsec.multi-role-control.v1", "commit": COMMIT, "cases": self.cases}
        self.calls = []

    def scan(self):
        self.calls.append("scan")
        return scan()

    def investigate(self, case):
        self.calls.append(case["row"])
        return context(case) if case["row"] == 6 else None

    def step(self):
        return advance_roles(self.db, self.contract, self.cases, self.scan, self.investigate)

    def test_durable_four_roles_and_final_replay(self):
        for i in range(4):
            state = self.step()
            self.assertEqual(state["completed"], list(ROLES[:i+1]))
        self.assertEqual(state["status"], "review_ready")
        self.assertEqual(self.step(), state)
        self.assertEqual(self.calls, ["scan",6,8])
        self.assertEqual(state["outputs"]["A3"]["optional_tool_attempts"], 1)
        self.assertEqual(len(state["outputs"]["A4"]["items"]), 2)
        self.assertEqual(state["outputs"]["A4"]["status"], "insufficient_evidence")
        self.assertNotIn("PRIVATE", str(state["outputs"]["A3"]))

    def test_missing_archive_is_not_clean(self):
        result = associate_cases(ingest(scan(), COMMIT), self.cases, COMMIT)
        self.assertEqual([x["relationship"] for x in result["cases"]],
                         ["candidate_same_location","no_archived_match"])
        self.assertIn("missing_archived_match_not_clean_scan", result["limitations"])

    def test_invalid_scope_and_citations(self):
        for key in ("commit", "model", "citation", "gate"):
            c = context(CASE)
            if key == "commit":
                c["commit"] = "f"*40
            elif key == "model":
                c["model_attempts"] = 1
            elif key == "citation":
                c["receiver_evidence"]["citations"] = [dict(c["receiver_evidence"]["citations"][0], id="d"*64)]
            else:
                c["facts"]["baseline_gate"] = "baseline_contradicted"
            with self.subTest(key=key), self.assertRaises(ValueError):
                project_context(CASE, c, COMMIT)

    def test_archive_scope(self):
        for field, value in (("commit","f"*40), ("fresh_scanner_runs",1), ("evidence_ready",0)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                ingest(dict(scan(), **{field: value}), COMMIT)

    def test_stage_contract_cannot_change(self):
        self.step()
        with self.assertRaises(ValueError):
            advance(self.db, self.contract, lambda *args: {}, stages=("A2","A1","A3","A4"))
        with self.assertRaises(ValueError):
            advance(self.db, self.contract, lambda *args: {})
        self.assertEqual(self.calls, ["scan"])

    def test_interruption_is_not_replayed(self):
        self.step()
        self.step()
        def interrupt(case):
            raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            advance_roles(self.db, self.contract, self.cases, self.scan, interrupt)
        state = self.step()
        self.assertEqual(state["status"], "in_flight")
        self.assertEqual(state["pending_stage"], "A3")
        self.assertEqual(self.calls, ["scan"])

    def test_storage_tampering(self):
        self.step()
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE stages SET body=? WHERE position=0", (b"{}",))
        with self.assertRaises(ValueError):
            self.step()
        self.assertEqual(self.calls, ["scan"])
