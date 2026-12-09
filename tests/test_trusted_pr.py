import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from app.trusted_pr import orchestrate, minimal_metadata, worker_environment
from app.product_pr import STAGES

PR = {"repo": "team/repo", "number": 7, "pr_id": 111, "repository_id": 21,
      "base_tip": "a" * 40, "head": "b" * 40, "draft": False}


class TrustedPRTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.job = self.root / "job"
        self.checkout = self.root / "repo"
        self.checkout.mkdir()
        self.cache = self.root / "cache"
        self.cache.mkdir()
        self.catalog = self.root / "catalog"
        self.catalog.touch()
        self.database = self.root / "workspace.sqlite"
        self.read = Mock(side_effect=lambda *a: dict(minimal_metadata(PR), body="PRIVATE_BODY"))
        self.scan = Mock(return_value={"status": "review_ready", "completed": list(STAGES),
                                       "new_scanner_invocations": 15})
        self.dossier = {"pr": PR, "production_approved": False, "review_required": True}
        self.load = Mock(return_value=(self.dossier, {"private": "PRIVATE_REPORT"}))
        self.admit = Mock(return_value={"status": "admitted_private", "id": "receipt",
                                       "replayed": False, "production_approved": False})

    def invoke(self, **kw):
        args = dict(token="PRIVATE_TOKEN", database=self.database, consent=True,
                    read=self.read, scan=self.scan, load=self.load, admit=self.admit,
                    docker_check=lambda:None)
        args.update(kw)
        return orchestrate(PR, self.job, self.checkout, ["credential.txt"], self.catalog,
                           "sha256:" + "c" * 64, self.cache, **args)

    def test_two_reads_and_private_admission_order(self):
        events = []
        def read(*a):
            events.append("read")
            return dict(minimal_metadata(PR), body="PRIVATE_BODY")
        def scan(*a):
            events.append("scan")
            self.assertNotIn("APPSEC_GITHUB_TOKEN", os.environ)
            self.assertEqual(a[2], minimal_metadata(PR))
            self.assertEqual(os.getenv("APPSEC_HOSTED_OPT_IN"), "no")
            return self.scan.return_value
        def load(*a):
            events.append("load")
            return self.load.return_value
        def admit(*a, **kw):
            events.append("admit")
            receipt = kw["currentness"]
            self.assertEqual(receipt["pr"], PR)
            self.assertFalse(receipt["remote_attestation"])
            self.assertNotIn("PRIVATE", str(receipt))
            return dict(self.admit.return_value, currentness_digest="a"*64)
        with patch.dict(os.environ, APPSEC_GITHUB_TOKEN="PRIVATE_TOKEN", GROQ_API_KEY="PRIVATE_KEY"):
            r = self.invoke(read=read, scan=scan, load=load, admit=admit)
            self.assertEqual(os.getenv("APPSEC_GITHUB_TOKEN"), "PRIVATE_TOKEN")
        self.assertEqual(events, ["read", "scan", "load", "read", "admit"])
        self.assertEqual(r["status"], "admitted_current_at_check")
        self.assertEqual(r["remote_reads_attempted"], 2)
        self.assertTrue(r["currentness_recorded"])
        self.assertNotIn("PRIVATE", str(r))

    def test_stale_before_scan_no_job_or_database(self):
        stale = minimal_metadata(dict(PR, head="d" * 40))
        self.read.side_effect = None
        self.read.return_value = stale
        r = self.invoke()
        self.assertEqual(r["phase"], "pre_scan_currentness")
        self.assertFalse(self.job.exists())
        self.assertFalse(self.database.exists())
        self.scan.assert_not_called()
        self.admit.assert_not_called()

    def test_stale_after_scan_no_admission(self):
        self.read.side_effect = [minimal_metadata(PR), minimal_metadata(dict(PR, head="d" * 40))]
        r = self.invoke()
        self.assertEqual(r["phase"], "post_scan_currentness")
        self.assertEqual(r["scanner_invocations"], 15)
        self.assertEqual(r["admission"], "not_performed")
        self.admit.assert_not_called()

    def test_failed_worker_never_loads_or_admits(self):
        self.scan.return_value = {"status": "in_flight", "completed": [], "new_scanner_invocations": None}
        r = self.invoke()
        self.assertEqual(r["phase"], "local_worker")
        self.assertIsNone(r["scanner_invocations"])
        self.load.assert_not_called()
        self.admit.assert_not_called()
        self.read.assert_called_once()

    def test_sealed_identity_or_synthetic_policy_rejected(self):
        for altered in (dict(self.dossier, pr=dict(PR, number=8)),
                        dict(self.dossier, synthetic_secret_policy=True)):
            self.load.return_value = altered, {}
            r = self.invoke()
            self.assertEqual(r["phase"], "sealed_evidence")
            self.admit.assert_not_called()

    def test_scan_only_and_replay(self):
        self.scan.return_value["new_scanner_invocations"] = 0
        r = self.invoke(database=None)
        self.assertEqual(r["status"], "review_ready_current_at_check")
        self.assertEqual(r["scanner_invocations"], 0)
        self.admit.assert_not_called()

    def test_consent_and_unsafe_destination_fail_before_network(self):
        with self.assertRaises(ValueError):
            self.invoke(consent=False)
        with self.assertRaises(ValueError):
            self.invoke(database=self.catalog)
        with self.assertRaises(ValueError):
            self.invoke(database=self.checkout / "db.sqlite")
        self.read.assert_not_called()

    def test_remote_docker_rejected_before_job_or_scan(self):
        def fail():
            raise ValueError("Not a local socket")
        r=self.invoke(docker_check=fail)
        self.assertEqual(r["status"],"incomplete")
        self.assertEqual(r["phase"],"local_docker")
        self.assertEqual(r["scanner_invocations"],0)
        self.assertFalse(self.job.exists())
        self.scan.assert_not_called()
        self.admit.assert_not_called()

    def test_hardlinked_database_alias_rejected_before_read(self):
        self.catalog.chmod(0o600)
        os.link(self.catalog,self.database)
        with self.assertRaises(ValueError):
            self.invoke()
        self.read.assert_not_called()

    def test_environment_restored_on_failure(self):
        with patch.dict(os.environ, APPSEC_GITHUB_TOKEN="PRIVATE_TOKEN", GROQ_API_KEY="PRIVATE_KEY"):
            with self.assertRaises(RuntimeError):
                with worker_environment():
                    self.assertNotIn("APPSEC_GITHUB_TOKEN", os.environ)
                    self.assertNotIn("GROQ_API_KEY", os.environ)
                    raise RuntimeError("fixture")
            self.assertEqual(os.getenv("APPSEC_GITHUB_TOKEN"), "PRIVATE_TOKEN")
