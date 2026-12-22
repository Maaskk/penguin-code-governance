"""Authored tests for closure tooling. These fixtures are not evaluation results."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from copy import deepcopy

from benchmark import rc_blind_evaluation as blind
from benchmark.rc_guided_demo import export_demo, run
from benchmark.rc_scorecard import project
from benchmark.rc_team_rollback import confirm_receipt


class ClosureToolsTest(unittest.TestCase):
    def test_blind_scoring_and_explicit_missing_timing(self):
        digest = "a" * 64
        cohort = {"schema":"penguin.blind-cohort.v1", "cases":{"one":"b"*64}}
        oracle = {"schema":"penguin.blind-oracle.v1", "cohort_sha256":digest,
                  "cases":{"one":{"observations":{"first":"issue-a","second":"issue-b","negative":None},
                                  "claims":{"wrong":"unsupported"}}}}
        raw_rows = (
            {"state":"incomplete","groups":[["first"]],"claims":[],"timings_ms":{"r1":900}},
            {"state":"complete","groups":[["first"],["second"]],"claims":[],"timings_ms":{"different":800}},
            {"state":"complete","groups":[["first","second"],["negative"]],"claims":["wrong","unjudged"],
             "timings_ms":{"r1":700}},
        )
        arms={name:{"schema":"penguin.blind-arm.v1","cohort_sha256":digest,
                    "configuration_sha256":"c"*64,"arm":name,"cases":{"one":row}}
              for name,row in zip(blind.ARMS,raw_rows)}
        metrics=blind.evaluate(cohort,digest,oracle,arms)["arms"]
        self.assertEqual(metrics["scanner_union"]["missed_findings"],1)
        self.assertEqual(metrics["scanner_union"]["incomplete_cases"],1)
        self.assertEqual(metrics["full_workflow"]["false_merges"],1)
        self.assertEqual(metrics["full_workflow"]["unsupported_claims"],1)
        self.assertEqual(metrics["full_workflow"]["unassessed_claims"],1)
        self.assertEqual(metrics["full_workflow"]["false_alert_locations"],1)
        self.assertIsNone(metrics["full_workflow"]["median_reviewer_ms"])
        arms["improved_rule"]["cases"]["one"]["timings_ms"]["r1"]=800
        self.assertEqual(blind.evaluate(cohort,digest,oracle,arms)["arms"]["full_workflow"]["median_reviewer_ms"],700)
        malformed=deepcopy(arms)
        malformed["full_workflow"]["cases"]["one"]["groups"].append(["first"])
        with self.assertRaises(ValueError):
            blind.evaluate(cohort,digest,oracle,malformed)
        with self.assertRaises(ValueError):
            blind.evaluate(cohort,"0"*64,oracle,arms)

    def test_freeze_hashes_without_emitting_paths_and_rejects_links(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve()
            fixture=root/"authored.txt"
            fixture.write_text("authored file")
            cohort=blind.freeze(root,{"id1":fixture.name})
            self.assertEqual(cohort["schema"],"penguin.blind-cohort.v1")
            self.assertNotIn(fixture.name,str(cohort))
            link=root/"link.txt"
            link.symlink_to(fixture)
            with self.assertRaises(ValueError):
                blind.freeze(root,{"id1":link.name})
            with self.assertRaises(ValueError):
                blind.freeze(root,{"id1":fixture.name,"id2":fixture.name})

    def test_real_guided_worker_and_scoped_review(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            receipt=run(Path(folder),"java","deferred")
            destination = Path(folder) / "exports"
            output = export_demo(Path(folder), destination, receipt)
            self.assertEqual(json.loads((output / "review.json").read_text()), receipt)
            self.assertTrue((output / "repository" / "Example.java").is_file())
            self.assertEqual({f.name for f in output.iterdir()}, {"repository", "review.json"})
            self.assertEqual(receipt["decision"], "deferred")
            self.assertEqual(len(receipt["evidence"]), 2)
        self.assertEqual(receipt["stages"],["collect","correlate","investigate","report"])
        self.assertEqual(receipt["observations"],2)
        self.assertEqual(receipt["human_events"],1)
        self.assertEqual(receipt["new_scans"],0)
        self.assertEqual(receipt["model_requests"],0)

    def test_scorecard_drops_raw_details_and_fails_closed(self):
        repo="github.com/synthetic/fixture"
        rev="b"*40
        doc={"repo":{"name":repo,"commit":rev},
             "checks":[{"name":"Branch-Protection","score":-1,"details":["PRIVATE_DETAIL"]}]}
        result=project(doc,repo,rev,"a"*64)
        self.assertEqual(result["results"],{"Branch-Protection":None})
        self.assertNotIn("PRIVATE_DETAIL",str(result))
        self.assertIsNone(result["release_policy_decision"])
        with self.assertRaises(ValueError):
            project(doc,repo,"b"*39+"c","a"*64)

    def test_team_gate_demands_two_distinct_bound_receipts_and_no_extras(self):
        candidate, prior = "a"*40, "b"*40
        image, old = "sha256:"+"c"*64, "sha256:"+"d"*64
        receipt={"release_revision":candidate,"previous_release_revision":prior,"image_id":image,
                 "previous_image_id":old,"new_scans":0,"model_requests":0,"automatic_decisions":0,
                 "production_approved":False}
        receipt.update({k:True for k in ("two_image_rollback","compatible_schema","later_human_events_preserved",
                                         "previous_worker_completed_job","forward_job_idempotent",
                                         "nonroot_runtime_modes_verified")})
        confirm_receipt(receipt,candidate,image,prior,old)
        with self.assertRaises(ValueError):
            confirm_receipt(dict(receipt,new_scans=1),candidate,image,prior,old)
