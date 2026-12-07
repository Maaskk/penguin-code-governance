import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from app.live_receipts import validate_receipts
from app.role_workflow import coordinate


class LiveReceiptTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.contract = {"mode": "deterministic", "commit": "fixture"}
        self.state = {"contract": self.contract, "status": "parsed", "calls": 0,
                      "engines": {"semgrep": "parsed", "pmd": "parsed"},
                      "attempts": {"semgrep": 1, "pmd": 1}, "events": []}
        for engine in ("semgrep", "pmd"):
            path = self.root / f"{engine}-1.sarif"
            path.write_text(json.dumps({"runs": [{"invocations": [{"executionSuccessful": True}]}]}))
            path.with_suffix(".exitcode").write_text("0")
            self.state["events"].append({"kind": "scan", "engine": engine,
                                        "artifact": path.name, "receipt": self.receipt(path)})

    @staticmethod
    def receipt(path):
        return {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "issues": []}

    def run_case(self):
        return validate_receipts(self.root, self.state, self.contract, self.receipt)

    def test_valid_receipts(self):
        selected, attempts = self.run_case()
        self.assertEqual(set(selected), {"semgrep", "pmd"})
        self.assertEqual(attempts, 2)

    def test_changed_bytes(self):
        (self.root / "pmd-1.sarif").write_text("{}")
        with self.assertRaisesRegex(ValueError, "receipt changed"):
            self.run_case()

    def test_missing_or_nonzero_exit(self):
        path = self.root / "pmd-1.exitcode"
        path.unlink()
        with self.assertRaises(ValueError):
            self.run_case()
        path.write_text("1")
        with self.assertRaisesRegex(ValueError, "exit status zero"):
            self.run_case()

    def test_missing_invocation(self):
        path = self.root / "pmd-1.sarif"
        path.write_text('{"runs":[{}]}')
        self.state["events"][1]["receipt"] = self.receipt(path)
        with self.assertRaisesRegex(ValueError, "invocation not confirmed"):
            self.run_case()

    def test_incomplete_contract_and_event_identity(self):
        self.state["status"] = "scanner_in_flight"
        with self.assertRaises(ValueError):
            self.run_case()
        self.state["status"] = "parsed"
        self.state["events"][1]["artifact"] = "../pmd-1.sarif"
        with self.assertRaises(ValueError):
            self.run_case()

    def test_live_handoff_cannot_claim_unverified_coverage(self):
        scan = {"commit": "fixture", "mode": "live_scanner_receipt_replay", "fresh_scanner_runs": 0,
                "execution_attempts": 2, "receipt_status": "validated", "results": [],
                "observations": 0, "evidence_ready": 0}
        inv = {"commit": "fixture", "status": "needs_review", "binding": {"source": "A.java", "sink_line": 1}, "evidence": {}}
        result = coordinate(scan, inv, lambda: self.fail("must not execute"))
        self.assertEqual(result["A1"]["mode"], "live_receipt_ingestion")
        self.assertEqual(result["A1"]["execution_attempts"], 2)
        self.assertTrue(result["review_required"])
        scan["receipt_status"] = "incomplete"
        with self.assertRaises(ValueError):
            coordinate(scan, inv, lambda: None)
