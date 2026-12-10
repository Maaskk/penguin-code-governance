import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

from app.dojo_live_acceptance import execute,names
from app.product_dojo import TOOLS,ACCEPTED_RECEIPT,RC_ACCEPTED_RECEIPT

PROJECT="penguin-dojo-pilot-test123"
BASE="http://127.0.0.1:18080"
TOKEN="synthetic-local-token-"+"a"*40
PASSWORD="f"*48


class LiveAcceptanceTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.instance=Mock(return_value=(self.root,BASE,"a"*64,PASSWORD))
        self.fixture=patch("app.dojo_live_acceptance.load_fixture",side_effect=lambda j,t:(
            {"tool":t,"artifact_sha256":"b"*64,"observations":1,"receipt":ACCEPTED_RECEIPT},b"fixture")).start()
        self.addCleanup(patch.stopall)
        self.created={}
        self.requests=[]
        self.request=Mock(side_effect=self.call)
        self.pilot=Mock(return_value={"status":"synthetic_lifecycle_verified","remote_writes_attempted":6,
                                      "steps":[{"replay_zero_writes":True} for _ in range(6)]})

    def call(self,base,path,*,token=None,body=None):
        self.assertEqual(base,BASE)
        self.requests.append(path)
        if path=="api-token-auth/":
            self.assertEqual(body,{"username":"admin","password":PASSWORD})
            return {"token":TOKEN}
        self.assertEqual(token,TOKEN)
        if body is not None:
            ident=len(self.created)+1
            row={"id":ident,**body}
            self.created[path+str(ident)+"/"]=row
            return row
        return self.created[path]

    def run_live(self,**kw):
        return execute(self.root,PROJECT,self.root/"job",instance=self.instance,
                       request=self.request,run_pilot=self.pilot,**kw)

    def test_consent_and_artifacts_precede_any_credentials(self):
        with self.assertRaises(ValueError):
            self.run_live(issue_admin_token=True)
        self.fixture.assert_not_called()
        self.instance.assert_not_called()
        self.fixture.side_effect=ValueError("fixture changed")
        with self.assertRaises(ValueError):
            self.run_live(consent=True,issue_admin_token=True)
        self.instance.assert_not_called()
        self.request.assert_not_called()

    def test_three_scopes_and_six_imports_on_bound_instance(self):
        result=self.run_live(consent=True,issue_admin_token=True)
        self.assertEqual(result["status"],"synthetic_lifecycle_verified")
        self.assertEqual(result["scope_writes_attempted"],3)
        self.assertEqual(result["scope_reads_attempted"],3)
        self.assertEqual(self.instance.call_count,2)
        self.assertEqual(len(self.requests),7)
        self.assertEqual(self.pilot.call_args.args[1:5],(2,names(PROJECT)[1],3,names(PROJECT)[2]))
        self.assertTrue(self.pilot.call_args.kwargs["reimport"])
        self.assertNotIn(TOKEN,str(result))
        self.assertNotIn(PASSWORD,str(result))
        saved=json.loads((self.root/"synthetic-lifecycle/receipt.json").read_text())
        self.assertEqual(saved,result)
        with self.assertRaises(ValueError):
            self.run_live(consent=True,issue_admin_token=True)
        self.assertEqual(len(self.requests),7)

    def test_token_failure_does_not_create_scope(self):
        self.request.side_effect=ValueError("auth failed")
        result=self.run_live(consent=True,issue_admin_token=True)
        self.assertEqual(result["phase"],"local_authentication")
        self.assertEqual(result["scope_writes_attempted"],0)
        self.assertFalse((self.root/"synthetic-lifecycle").exists())
        self.pilot.assert_not_called()

    def test_uncertain_scope_write_stops_without_retry(self):
        def fail(base,path,**kw):
            if path=="products/":
                raise TimeoutError("uncertain")
            return self.call(base,path,**kw)
        self.request.side_effect=fail
        result=self.run_live(consent=True,token=TOKEN)
        self.assertEqual(result["phase"],"create_products")
        self.assertEqual(result["scope_writes_attempted"],2)
        self.assertIn("product_types",result["scope"])
        self.pilot.assert_not_called()
        with self.assertRaises(ValueError):
            self.run_live(consent=True,token=TOKEN)

    def test_changed_runtime_blocks_artifact_transfer(self):
        self.instance.side_effect=[(self.root,BASE,"a"*64,PASSWORD),
                                   (self.root,BASE,"c"*64,PASSWORD)]
        result=self.run_live(consent=True,token=TOKEN)
        self.assertEqual(result["status"],"incomplete")
        self.pilot.assert_not_called()


    def use_rc_fixture(self):
        self.fixture.side_effect=lambda j,t: (
            {"tool":t,"artifact_sha256":"c"*64,"observations":1,"receipt":RC_ACCEPTED_RECEIPT},b"rc")

    def original_receipt(self):
        folder=self.root/"synthetic-lifecycle"
        folder.mkdir(mode=0o700)
        path=folder/"receipt.json"
        path.write_text(json.dumps({"schema":"appsec.dojo-live-acceptance.v1",
            "status":"synthetic_lifecycle_verified","phase":"completed","project":PROJECT,
            "release_plan_sha256":"a"*64,"production_approved":False,"private_repository_exports":0}))
        path.chmod(0o600)
        return path

    def test_rc_requires_exact_fixture_and_completed_original(self):
        with self.assertRaises(ValueError):
            self.run_live(consent=True,token=TOKEN,rc_worker=True)
        self.instance.assert_not_called()
        self.use_rc_fixture()
        with self.assertRaises(ValueError):
            self.run_live(consent=True,token=TOKEN)
        with self.assertRaises((ValueError,OSError)):
            self.run_live(consent=True,token=TOKEN,rc_worker=True)
        self.request.assert_not_called()
        self.pilot.assert_not_called()

    def test_rc_separate_scope_and_no_repeat(self):
        import hashlib
        path=self.original_receipt()
        original=path.read_bytes()
        self.use_rc_fixture()
        result=self.run_live(consent=True,token=TOKEN,rc_worker=True)
        self.assertEqual(result["status"],"synthetic_lifecycle_verified")
        self.assertEqual(result["profile"],"rc_worker")
        self.assertEqual(result["original_lifecycle_sha256"],hashlib.sha256(original).hexdigest())
        self.assertEqual(path.read_bytes(),original)
        self.assertEqual(self.pilot.call_args.args[1:5],(2,names(PROJECT,True)[1],3,names(PROJECT,True)[2]))
        self.assertEqual(self.pilot.call_args.kwargs["outbox"],self.root/"synthetic-lifecycle-rc-worker/outbox.sqlite")
        self.assertEqual(json.loads((self.root/"synthetic-lifecycle-rc-worker/receipt.json").read_text()),result)
        count=len(self.requests)
        with self.assertRaises(ValueError):
            self.run_live(consent=True,token=TOKEN,rc_worker=True)
        self.assertEqual(len(self.requests),count)

    def test_rc_uncertain_scope_cannot_retry(self):
        self.original_receipt()
        self.use_rc_fixture()
        def fail(base,path,**kw):
            if path=="products/":
                raise TimeoutError("uncertain")
            return self.call(base,path,**kw)
        self.request.side_effect=fail
        result=self.run_live(consent=True,token=TOKEN,rc_worker=True)
        self.assertEqual(result["phase"],"create_products")
        self.pilot.assert_not_called()
        count=self.request.call_count
        with self.assertRaises(ValueError):
            self.run_live(consent=True,token=TOKEN,rc_worker=True)
        self.assertEqual(self.request.call_count,count)
