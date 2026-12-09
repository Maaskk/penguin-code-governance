import json
from pathlib import Path
import tempfile
import unittest

from app.release_evidence import seal, verify, build

COMMIT = "a" * 40
SUITES = ("test_one", "test_two")


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.summary = {"schema": "appsec.pr-acceptance.v1", "engine_commit": COMMIT,
                        "status": "offline_checks_passed", "model_requests": 0, "external_writes": 0,
                        "production_approved": False,
                        "tests": [{"suite": s, "tests": 2, "status": "passed", "skipped": 0,
                                   "log": s + ".log"} for s in SUITES],
                        "defectdojo": {"status": "accepted_artifact_dry_run_verified",
                                       "consolidated_pilot_dry_run_verified": True,
                                       "remote_reads": 0, "remote_writes": 0,
                                       "plans": [{"tool": t} for t in ("semgrep", "bandit", "pmd")]},
                        "recovery": {"status": "verified", "backup_integrity": "ok",
                                     "restored_identity_matches": True, "source_unchanged": True,
                                     "cross_scope_denied": True, "receipt_views_verified": True,
                                     "production_approved": False}}
        for s in SUITES:
            self.write(s + ".log", "test_a ... ok\ntest_b ... ok\n\nRan 2 tests in 0.1s\n\nOK\n")
        self.save()

    def write(self, name, text):
        p = self.root / name
        p.write_text(text)
        p.chmod(0o600)

    def save(self):
        self.write("summary.json", json.dumps(self.summary))

    def test_seal_verify_and_no_overwrite(self):
        receipt = seal(self.root, COMMIT, SUITES)
        self.assertEqual(receipt, verify(self.root, COMMIT, SUITES))
        self.assertEqual(receipt["tests_passed"], 4)
        self.assertFalse(receipt["production_approved"])
        with self.assertRaises(FileExistsError):
            seal(self.root, COMMIT, SUITES)

    def test_log_tampering_rejected_even_if_still_passes(self):
        seal(self.root, COMMIT, SUITES)
        self.write("test_one.log", "other test ... ok\n\nRan 2 tests in 0.2s\n\nOK\n")
        with self.assertRaises(ValueError):
            verify(self.root, COMMIT, SUITES)

    def test_failed_skipped_and_inconsistent_count(self):
        for log in ("Ran 2 tests in 0.1s\n\nFAILED (failures=1)\n",
                    "Ran 2 tests in 0.1s\n\nOK (skipped=1)\n",
                    "Ran 3 tests in 0.1s\n\nOK\n"):
            self.write("test_one.log", log)
            with self.assertRaises(ValueError):
                build(self.root, COMMIT, SUITES)

    def test_missing_suite_and_wrong_commit(self):
        with self.assertRaises(ValueError):
            build(self.root, "b" * 40, SUITES)
        with self.assertRaises(ValueError):
            build(self.root, COMMIT, ("test_one",))
        self.summary["tests"][0]["log"] = "../outside"
        self.save()
        with self.assertRaises(ValueError):
            build(self.root, COMMIT, SUITES)

    def test_recovery_and_remote_write_required(self):
        self.summary["recovery"]["cross_scope_denied"] = False
        self.save()
        with self.assertRaises(ValueError):
            build(self.root, COMMIT, SUITES)
        self.summary["recovery"]["cross_scope_denied"] = True
        self.summary["external_writes"] = 1
        self.save()
        with self.assertRaises(ValueError):
            build(self.root, COMMIT, SUITES)

    def test_collaboration_extension_fails_closed(self):
        self.summary["collaboration_recovery"]={"status":"verified","events_before":7,"events_after":8,
            "decision_preserved":True,"evidence_request_preserved":True,"submission_replay_verified":True,
            "stale_edit_rejected":True,"cross_scope_denied":True,"viewer_write_denied":True,
            "source_unchanged":True,"checkpoint_unchanged":True,"production_approved":False,
            "mode":"synthetic_in_process_api"}
        self.save()
        self.assertEqual(build(self.root,COMMIT,SUITES)["collaboration_recovery"],"verified_synthetic_human_workflow")
        self.summary["collaboration_recovery"]["stale_edit_rejected"]=False
        self.save()
        with self.assertRaises(ValueError):
            build(self.root,COMMIT,SUITES)

    def test_release_rehearsal_extension_fails_closed(self):
        self.summary["release_rehearsal"]={"status":"verified","candidate_commit":COMMIT,"previous_commit":"b"*40,
            "events_before":8,"events_after":9,"candidate_view_verified":True,"previous_view_verified":True,
            "forward_view_verified":True,"source_unchanged":True,"checkpoint_unchanged":True,
            "cross_scope_denied":True,"receipt_views_verified":True,"mode":"isolated_packaged_python_test_client",
            "production_approved":False,"docker_build_verified":False,"service_cutover_performed":False}
        self.save()
        self.assertEqual(build(self.root,COMMIT,SUITES)["release_rehearsal"],"verified_packaged_python_rollback_rehearsal")
        self.summary["release_rehearsal"]["events_after"]=8
        self.save()
        with self.assertRaises(ValueError):
            build(self.root,COMMIT,SUITES)

    def test_symlink_and_public_log_rejected(self):
        p = self.root / "test_one.log"
        p.chmod(0o644)
        with self.assertRaises(ValueError):
            build(self.root, COMMIT, SUITES)
        p.unlink()
        p.symlink_to(self.root / "test_two.log")
        with self.assertRaises(ValueError):
            build(self.root, COMMIT, SUITES)
