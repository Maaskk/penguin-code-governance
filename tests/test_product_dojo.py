import json
import unittest
from unittest.mock import patch,Mock
from app.product_dojo import build_plan,load_fixture,send_once,reconcile,scope_check
from test_operational_pipeline import OperationalPipelineTest as Fixture

BASE="https://dojo.example.invalid"
TOKEN="synthetic-token"


class ProductDojoTest(unittest.TestCase):
    setUp_fixture=Fixture.setUp
    fake_scan=Fixture.fake_scan
    invoke=Fixture.invoke

    def setUp(self):
        self.setUp_fixture()
        r=self.invoke()
        self.assertEqual(r["status"],"review_ready")
        env=json.loads((self.job/"review_introduced/ordinary/receipt.json").read_bytes())
        patcher=patch.multiple("app.product_dojo",ACCEPTED_RECEIPT=env["sha256"],ACCEPTED_SNAPSHOT="a"*64)
        patcher.start();self.addCleanup(patcher.stop)
        self.outbox=self.root/"dojo.sqlite"
        self.rows={("products",10):{"id":10,"name":"Synthetic product"},
                   ("engagements",20):{"id":20,"product":10,"name":"Fixture engagement"},
                   ("tests",30):{"id":30,"engagement":20,"test_type":40},
                   ("test_types",40):{"id":40,"name":"semgrep Scan (SARIF)"}}
        self.read=Mock(side_effect=lambda base,token,kind,ident:self.rows[(kind,ident)])
        self.send=Mock(return_value={"test_id":30,"engagement_id":20,"test_import_id":50})

    def plan(self,operation="import",test=None):
        return build_plan(self.job,"semgrep",10,"Synthetic product",20,"Fixture engagement",operation,test)[0]

    def test_exact_fixture_and_no_raw_messages(self):
        plan=self.plan()
        p=plan["payload"]
        self.assertEqual(p["expected_test_type"],"semgrep Scan (SARIF)")
        self.assertEqual(p["fields"]["scan_type"],"SARIF")
        self.assertEqual(p["fields"]["close_old_findings"],"false")
        self.assertEqual(p["fields"]["do_not_reactivate"],"true")
        self.assertNotIn("fixture scanner message",str(plan))
        self.assertFalse(p["private_repository_export"])
        f=self.job/"dojo-dry-run/semgrep.sarif"
        f.write_bytes(f.read_bytes()+b" ")
        with self.assertRaises(ValueError):
            load_fixture(self.job,"semgrep")

    def test_import_replay_never_sends_twice(self):
        plan=self.plan()
        first=send_once(self.outbox,BASE,TOKEN,self.job,plan,read_scope=self.read,send=self.send)
        self.assertEqual(first["status"],"acknowledged_needs_reconciliation")
        second=send_once(self.outbox,BASE,TOKEN,self.job,plan,read_scope=self.read,send=self.send)
        self.assertTrue(second["replayed"])
        self.assertEqual(second["remote_write_attempts_this_invocation"],0)
        self.send.assert_called_once()
        self.assertEqual(self.read.call_count,2)
        changed=build_plan(self.job,"semgrep",10,"Different product display name",20,"Fixture engagement")[0]
        with self.assertRaises(ValueError):
            send_once(self.outbox,BASE,TOKEN,self.job,changed,read_scope=self.read,send=self.send)
        self.send.assert_called_once()

    def test_uncertain_outcome_blocks_retry(self):
        plan=self.plan()
        self.send.side_effect=TimeoutError
        first=send_once(self.outbox,BASE,TOKEN,self.job,plan,read_scope=self.read,send=self.send)
        self.assertEqual(first["status"],"uncertain_needs_reconciliation")
        second=send_once(self.outbox,BASE,TOKEN,self.job,plan,read_scope=self.read,send=self.send)
        self.assertTrue(second["replayed"])
        self.send.assert_called_once()
        view=reconcile(self.outbox,BASE,TOKEN,self.job,plan,read_scope=self.read)
        self.assertFalse(view["retry_authorized"])
        self.assertEqual(view["remote_reads"],0)

    def test_scope_and_reimport_type(self):
        p=self.plan("reimport",30)
        self.assertEqual(scope_check(BASE,TOKEN,p["payload"],self.read)["remote_reads"],4)
        self.rows[("test_types",40)]["name"]="different tool"
        with self.assertRaises(ValueError):
            send_once(self.outbox,BASE,TOKEN,self.job,p,read_scope=self.read,send=self.send)
        self.send.assert_not_called()

    def test_reconciliation_exact_history_and_unexpected_closure(self):
        plan=self.plan()
        send_once(self.outbox,BASE,TOKEN,self.job,plan,read_scope=self.read,send=self.send)
        row={"id":50,"test":30,"commit_hash":plan["payload"]["commit"],"type":"import",
             "test_import_finding_action_set":[{"finding":1,"action":"N"}]}
        reader=Mock(return_value=row)
        result=reconcile(self.outbox,BASE,TOKEN,self.job,plan,read_scope=self.read,read_import=reader)
        self.assertEqual(result["status"],"bound_history_observed")
        self.assertEqual(result["action_counts"]["created"],1)
        reader.assert_called_once_with(BASE,TOKEN,"test_imports",50)
        row["test_import_finding_action_set"].append({"finding":2,"action":"C"})
        result=reconcile(self.outbox,BASE,TOKEN,self.job,plan,read_scope=self.read,read_import=reader)
        self.assertEqual(result["status"],"unexpected_lifecycle_actions")
        self.assertFalse(result["retry_authorized"])

    def test_forged_plan_rejected_before_transport(self):
        p=self.plan()
        p["payload"]["fields"]["close_old_findings"]="true"
        with self.assertRaises(ValueError):
            send_once(self.outbox,BASE,TOKEN,self.job,p,read_scope=self.read,send=self.send)
        self.read.assert_not_called()
        self.send.assert_not_called()


    def test_duplicate_action_identity_and_background_import_fail_closed(self):
        plan=self.plan()
        send_once(self.outbox,BASE,TOKEN,self.job,plan,read_scope=self.read,send=self.send)
        row={"id":50,"test":30,"commit_hash":plan["payload"]["commit"],"type":"import",
             "test_import_finding_action_set":[{"finding":1,"action":"N"},{"finding":1,"action":"N"}]}
        result=reconcile(self.outbox,BASE,TOKEN,self.job,plan,read_scope=self.read,read_import=Mock(return_value=row))
        self.assertEqual(result["status"],"manual_reconciliation_required")
        self.assertFalse(result["retry_authorized"])
        another=self.root/"background.sqlite"
        send_once(another,BASE,TOKEN,self.job,plan,read_scope=self.read,
                  send=Mock(return_value={"test_id":30,"engagement_id":20,"test_import_id":50,"background_import":True}))
        reader=Mock()
        result=reconcile(another,BASE,TOKEN,self.job,plan,read_scope=self.read,read_import=reader)
        self.assertEqual(result["status"],"manual_reconciliation_required")
        reader.assert_not_called()


del Fixture
