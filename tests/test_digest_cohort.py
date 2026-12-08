import json
from pathlib import Path
import subprocess
import unittest
from copy import deepcopy

from app.digest_cohort import (validate_manifest, selector_view, choose_plan,
                               project_plan, summarize, sha256)

ROOT = Path(__file__).resolve().parents[1]


def record(row, use="write_named_call_argument", gate="baseline_supported"):
    return {"row": row, "status": "baseline_completed",
            "facts": {"resource_claim": "supported", "flow_claim": "supported",
                      "baseline_gate": gate, "digest_use": use, "security_purpose": "unresolved"},
            "source": "private/path.java", "text": "SECRET"}


class DigestCohortTest(unittest.TestCase):
    def test_frozen_manifest(self):
        manifest = json.loads((ROOT/"docs/research/digest-cohort-v1.json").read_text())
        raw = subprocess.check_output(["git", "--no-replace-objects", "-C", str(ROOT),
                                       "cat-file", "blob", manifest["artifact_commit"]+":"+manifest["artifact_path"]])
        pilot = validate_manifest(manifest, raw)
        self.assertEqual(len(pilot), 12)
        self.assertEqual(sum(r["classification"] == "weak_digest_candidate" for r in pilot), 6)
        self.assertNotIn(0, [r["row"] for r in pilot])
        changed = deepcopy(manifest)
        changed["pilot"][0]["sink_line"] += 1
        with self.assertRaises(ValueError):
            validate_manifest(changed, raw)
        with self.assertRaises(ValueError):
            validate_manifest(manifest, raw + b"\n")

    def test_view_redaction_and_gate(self):
        records = [record(6), record(2, "direct_return"),
                   record(8, "not_examined", "outside_weak_digest_scope"),
                   {"row": 9, "status": "baseline_unavailable"}]
        view = selector_view(records)
        self.assertEqual([x["case_id"] for x in view["candidates"]], ["case-006"])
        self.assertNotIn("SECRET", str(view))
        self.assertNotIn("private/path", str(view))

    def test_invalid_facts_and_duplicate_rows(self):
        for items in ([record(2), record(2)], [record(1, "malicious")],
                      [record(1, "direct_return", "baseline_unresolved")]):
            with self.subTest(items=items), self.assertRaises(ValueError):
                selector_view(items)

    def test_budget_and_plan_origin(self):
        view = selector_view([record(6), record(2), record(9)])
        before = sha256(view)
        control = choose_plan(view)
        self.assertEqual(control["selected"], ["case-002", "case-006"])
        def reverse(v):
            v["candidates"].reverse()
            return [x["case_id"] for x in v["candidates"][:2]]
        fixture = choose_plan(view, strategy="scripted_fixture", choose=reverse)
        self.assertEqual(fixture["selected"], ["case-009", "case-006"])
        self.assertEqual(fixture["decision_origin"], "scripted_fixture")
        self.assertEqual(fixture["model_attempts"], 0)
        self.assertEqual(sha256(view), before)

    def test_reject_illegal_selection(self):
        view = selector_view([record(2), record(6), record(9)])
        for selected in (["case-001"], ["case-002", "case-002"],
                         ["case-002", "case-006", "case-009"], "case-002", [True]):
            with self.subTest(selected=selected), self.assertRaises(ValueError):
                choose_plan(view, strategy="scripted_fixture", choose=lambda v: selected)

    def test_project_abstention_and_unknown(self):
        view = selector_view([record(2), record(6), record(9)])
        measurements = {"case-002": {"observation": "unknown"},
                        "case-006": {"observation": "file_writer_constructor"},
                        "case-009": {"observation": "string_writer_constructor"}}
        result = project_plan(choose_plan(view), measurements)
        self.assertEqual(result["projected_new_receiver_observations"], 1)
        self.assertEqual(result["projected_unresolved"], 1)
        self.assertEqual(result["unselected_eligible"], 1)
        abstain = choose_plan(view, strategy="scripted_fixture", choose=lambda v: [])
        result = project_plan(abstain, measurements)
        self.assertEqual(result["unused_budget"], 2)
        self.assertEqual(result["projected_tool_executions"], 0)
        self.assertEqual(result["execution_mode"], "projection_from_exhaustive_control")

    def test_complete_denominator(self):
        records = [record(2), record(6), {"row": 8, "status": "baseline_unavailable"}]
        view = selector_view(records)
        measurements = {"case-002": {"observation": "unknown"},
                        "case-006": {"observation": "file_writer_constructor"}}
        result = summarize(records, view, measurements, [choose_plan(view)])
        self.assertEqual(result["cases"], 3)
        self.assertEqual(result["baseline_gate_counts"]["baseline_unavailable"], 1)
        self.assertEqual(result["actual_optional_tool_attempts"], 2)
        del measurements["case-002"]
        with self.assertRaises(ValueError):
            summarize(records, view, measurements, [])
