import json
import unittest
import os
import tempfile
from pathlib import Path
from contextlib import closing
import sqlite3
from unittest.mock import patch,Mock
from app.delegation_provider import body_for,choose
from app.hosted_budget import GROQ_MODEL
from app.sql_selection import canonical,digest
from app.delegation_receipt import usage_for
from app.claim_provider import ProviderUnavailable
from app.task_delegation import TOOLS

class DelegationProviderTest(unittest.TestCase):
    def view(self):
        return {"schema":"appsec.delegation-view.v1","goal":"evidence_gap","budget":1,
                "candidates":[{"id":f"t{i*2+j+1}","case":f"c{i+1}","tool":tool,
                  "scanner":"neither","collection_origin":"identifier_origin"}
                  for i in range(4) for j,tool in enumerate(TOOLS)]}
    def test_maximum_payload(self):
        body=body_for(self.view(),GROQ_MODEL)
        self.assertLessEqual(len(canonical(body)),2048)
        self.assertEqual(body["max_completion_tokens"],50)
        self.assertNotIn("BenchmarkTest",str(body))
        self.assertEqual(len(json.loads(body["messages"][1]["content"])["rows"]),8)
    def test_reject_unknown_field(self):
        v=self.view()
        v["candidates"][0]["path"]="secret"
        with self.assertRaises(ValueError):
            body_for(v,GROQ_MODEL)
    def test_reject_duplicate_task(self):
        v=self.view()
        v["candidates"][1]["tool"]=v["candidates"][0]["tool"]
        with self.assertRaises(ValueError):
            body_for(v,GROQ_MODEL)

    def invoke(self,action="t2",prompt=210,completion=12,expect_error=False):
        view=self.view()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            root.chmod(0o700)
            ledger=root/"ledger.sqlite"
            env={"APPSEC_FREE_MODEL":GROQ_MODEL,"GROQ_API_KEY":"fixture-not-a-real-key",
                 "APPSEC_HOSTED_OPT_IN":"yes","APPSEC_PUBLIC_BENCHMARK_CONSENT":"yes",
                 "APPSEC_GROQ_FREE_CONFIRMED":"yes","APPSEC_HOSTED_MAX_REQUESTS":"1",
                 "APPSEC_HOSTED_LEDGER":str(ledger)}
            response=Mock()
            response.status=200
            response.read.return_value=json.dumps({"usage":{"prompt_tokens":prompt,"completion_tokens":completion},
                "choices":[{"message":{"content":json.dumps({"action":action})}}]}).encode()
            with patch.dict(os.environ,env),patch("app.delegation_provider.http.client.HTTPSConnection") as https:
                conn=https.return_value
                conn.getresponse.return_value=response
                if expect_error:
                    with self.assertRaises(ProviderUnavailable):
                        choose(json.loads(canonical(view)),GROQ_MODEL)
                else:
                    self.assertEqual(choose(json.loads(canonical(view)),GROQ_MODEL),action)
                self.assertEqual(conn.request.call_count,1)
                body=json.loads(conn.request.call_args.args[2])
                self.assertNotIn("BenchmarkTest",str(body))
                self.assertEqual(digest(body),digest(body_for(view,GROQ_MODEL)))
                # Exhausted or uncertain ledger cannot dispatch a second HTTP request.
                with self.assertRaises(ProviderUnavailable):
                    choose(view,GROQ_MODEL)
                self.assertEqual(conn.request.call_count,1)
            if expect_error:
                with closing(sqlite3.connect(ledger)) as db:
                    self.assertEqual(db.execute("SELECT status FROM requests").fetchall(),[("failed",)])
                with self.assertRaises(ValueError):
                    usage_for(ledger,GROQ_MODEL,view)
            else:
                result=usage_for(ledger,GROQ_MODEL,view)
                self.assertEqual(result["total_tokens"],prompt+completion)
                self.assertEqual(result["request_sha256"],digest(body))
                self.assertEqual(result["requests"],1)

    def test_actual_transport_and_receipt_ledger(self):
        self.invoke()

    def test_valid_hosted_abstention(self):
        self.invoke(action="stop")

    def test_completion_over_cap_blocks_acceptance(self):
        self.invoke(completion=51,expect_error=True)

    def test_invalid_action_blocks_acceptance(self):
        self.invoke(action="shell",expect_error=True)
