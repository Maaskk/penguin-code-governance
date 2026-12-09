import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

from app.pr_readiness import inspect,side_inventory
from app.trusted_pr import minimal_metadata

PR={"repo":"team/repo","number":7,"pr_id":111,"repository_id":21,
    "base_tip":"a"*40,"head":"b"*40,"draft":False}


class ReadinessTest(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.checkout=self.root/"checkout";self.checkout.mkdir()
        self.cache=self.root/"cache";self.cache.mkdir()
        self.catalog=self.root/"catalog";self.catalog.write_bytes(b"fixture")
        self.job=self.root/"job"
        self.bind=Mock(return_value=dict(PR,merge_base="c"*40))
        self.inventory=Mock(return_value={"ordinary_files":1,"restricted_present":1})
        self.read=Mock(return_value=minimal_metadata(PR))

    def call(self,**kw):
        options=dict(consent=True,bind_pr=self.bind,inventory=self.inventory,read=self.read)
        options.update(kw)
        return inspect(PR,self.job,self.checkout,["private.txt"],self.catalog,"sha256:"+"d"*64,
                       self.cache,**options)

    def test_local_only_no_job_or_network(self):
        r=self.call()
        self.assertEqual(r["status"],"partial_readiness_verified")
        self.assertFalse(self.job.exists())
        self.assertEqual(r["scanner_invocations"],0)
        self.read.assert_not_called()
        self.assertNotIn("private.txt",str(r))

    def test_online_stale_denied(self):
        self.read.return_value=minimal_metadata(dict(PR,head="e"*40))
        r=self.call(online=True)
        self.assertEqual(r["phase"],"remote_identity")
        self.assertEqual(r["status"],"incomplete")
        self.assertEqual(r["remote_reads_attempted"],1)
        self.assertFalse(self.job.exists())

    def test_local_asset_failure_never_reads_remote(self):
        docker=Mock(side_effect=ValueError("private detail"))
        r=self.call(online=True,check_assets=True,docker_check=docker)
        self.assertEqual(r["phase"],"local_scanner_assets")
        self.assertEqual(r["status"],"incomplete")
        self.read.assert_not_called()
        self.assertNotIn("private detail",str(r))

    def test_all_checks_and_environment_isolation(self):
        def assets(*args):
            self.assertNotIn("APPSEC_GITHUB_TOKEN",os.environ)
            return {"images":{"a":{}},"trivy_database":{"db": "x"}}
        with patch.dict(os.environ,APPSEC_GITHUB_TOKEN="dummy"),patch("app.pr_readiness.Catalog") as cat:
            cat.return_value.sources.return_value={"snapshot":"fixture"}
            r=self.call(online=True,check_assets=True,docker_check=lambda:None,asset_policy=assets)
            self.assertEqual(os.environ["APPSEC_GITHUB_TOKEN"],"dummy")
        self.assertEqual(r["status"],"readiness_verified")
        self.assertEqual(r["remote_reads_attempted"],1)
        self.assertFalse(self.job.exists())
        self.assertNotIn("dummy",str(r))

    def test_no_consent(self):
        with self.assertRaises(ValueError):
            self.call(consent=False)
        self.bind.assert_not_called()

    def test_restricted_inventory_never_outputs_path_or_bytes(self):
        import hashlib
        source=Mock()
        raw=b"private fixture text\n"
        source.lookup.return_value={"blob":"a"*40,"sha256":hashlib.sha256(raw).hexdigest()}
        source._git.return_value=raw
        rows={"private.txt":{"regular":True,"size":len(raw),"oid":"a"*40},
              "demo.py":{"regular":True,"size":10,"oid":"b"*40}}
        with patch("app.pr_readiness.tree",return_value=(source,rows)):
            r=side_inventory(self.checkout,PR["head"],["private.txt"])
        self.assertEqual(r["restricted_present"],1)
        self.assertEqual(r["ordinary_files"],1)
        self.assertNotIn("private.txt",str(r))
        self.assertNotIn("private fixture text",str(r))
