import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from contextlib import closing
from copy import deepcopy
from unittest.mock import patch, Mock

from app.durable_workflow import advance
from app.hosted_budget import GROQ_MODEL
from app.sql_selection import STAGES, candidate_view, digest, canonical, advance_selection
from app.sql_selection_provider import request_body, choose_sql
from app.sql_selection_receipt import export, compare, read_checkpoint, read_usage
from app.sqli_benchmark import PIN
from app.sqli_audit import ARTIFACT_SHA256


class SelectionReceiptTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.baseline=self.root/"baseline.json"
        self.local=self.root/"local.sqlite"
        self.hosted=self.root/"hosted.sqlite"
        self.ledger=self.root/"ledger.sqlite"
        names=[f"BenchmarkTest{i:05d}.java" for i in range(100)]
        name=names[0]
        self.link={"file":name,"read_line":5,"sink_line":8,"call_id":"sql-call-0",
                   "origin":"identifier_origin","status":"local_may_dependency",
                   "candidate_alert_ids":[],"citation_ids":["a"*64],"review_required":True}
        report={"schema":"appsec.sql-role-result.v1","commit":PIN,"artifact_sha256":ARTIFACT_SHA256,
                "model_attempts":0,"state":{"status":"review_ready","outputs":{
                "A1":{"role":"A1","commit":PIN,"files":names,"observations":[]},
                "A2":{"role":"A2","commit":PIN,"calls":[{"file":name,"kind":"jdbc_call"}]},
                "A3":{"role":"A3","commit":PIN,"collection_reads":[{"file":name,"kind":"identifier_origin"}],
                      "links":[self.link]}}}}
        self.raw=canonical(report)
        self.baseline.write_bytes(self.raw)
        self.view,self.mapping=candidate_view(report,names)
        self.lc={"schema":"appsec.sql-selection.v1","commit":PIN,"mode":"local_policy",
                 "baseline_sha256":hashlib.sha256(self.raw).hexdigest(),"view_sha256":digest(self.view),
                 "mapping_sha256":digest(self.mapping),"source_hashes":{name:"b"*64},
                 "runtime_hashes":{"app/sql_selection.py":"c"*64},"checkout":str(self.root),
                 "model":None,"budget":None}
        self.hc=dict(self.lc,mode="hosted",model=GROQ_MODEL,budget=[str(self.ledger),1])
        self.lo=self.outputs("local_policy","c1")
        self.ho=self.outputs("hosted","c1")
        for path,contract,outputs in ((self.local,self.lc,self.lo),(self.hosted,self.hc,self.ho)):
            for _ in STAGES:
                advance(path,contract,lambda stage,previous:outputs[stage],stages=STAGES)
        with closing(sqlite3.connect(self.ledger)) as db,db:
            db.execute("CREATE TABLE budget (id INTEGER,model TEXT,request_limit INTEGER)")
            db.execute("INSERT INTO budget VALUES (1,?,1)",(GROQ_MODEL,))
            db.execute("CREATE TABLE requests (id INTEGER,digest TEXT,status TEXT,reserved_tokens INTEGER,prompt_tokens INTEGER,completion_tokens INTEGER)")
            db.execute("INSERT INTO requests VALUES (1,?,'completed',4096,190,13)",(digest(request_body(json.loads(canonical(self.view)),GROQ_MODEL)),))
        self.usage=read_usage(self.ledger,self.view)

    def outputs(self,mode,action):
        count=int(mode=="hosted")
        links=[deepcopy(self.link)] if action=="c1" else []
        tool=({"status":"executed","tool":"trace_collection_to_sql","case":action,"tool_executions":1,"links":links}
              if action=="c1" else {"status":"not_executed","tool_executions":0,"links":[]})
        return {"decision":{"status":"accepted","action":action,"origin":mode,
                            "decision_invocations":count,"accepted_responses":count},
                "investigate":tool,
                "review":{"status":"insufficient_evidence","review_required":True,
                          "new_local_dependency_witnesses":len(links),
                          "question":"evaluate_source_origin_and_sql_argument_semantics"}}

    def pair(self,lc=None,hc=None,lo=None,ho=None,usage=None):
        return compare(self.raw,(lc or self.lc,lo or self.lo),
                       (hc or self.hc,ho or self.ho),usage or self.usage)["payload"]

    def test_readonly_export_and_pair(self):
        paths=[self.local,self.hosted,self.ledger]
        before=[p.read_bytes() for p in paths]
        result=export(self.baseline,self.local,self.hosted,self.ledger)
        p=result["payload"]
        self.assertEqual(result["sha256"],digest(p))
        self.assertTrue(p["same_action"] and p["same_evidence"])
        self.assertTrue(p["hosted"]["reference_reproduced"])
        self.assertEqual(p["hosted"]["total_tokens"],203)
        self.assertEqual(p["local"]["total_tokens"],0)
        self.assertEqual(before,[p.read_bytes() for p in paths])
        self.assertNotIn(str(self.root),str(result))

    def test_contract_mismatches(self):
        for key,value in (("view_sha256","d"*64),("baseline_sha256","e"*64),
                          ("runtime_hashes",{"app/sql_selection.py":"f"*64}),
                          ("source_hashes",{self.link["file"]:"d"*64})):
            with self.subTest(key=key),self.assertRaises(ValueError):
                self.pair(hc=dict(self.hc,**{key:value}))

    def test_request_and_usage_mismatches(self):
        for field,value in (("request_sha256","0"*64),("completion_tokens",51),("requests",2)):
            with self.subTest(field=field),self.assertRaises(ValueError):
                self.pair(usage=dict(self.usage,**{field:value}))
        with closing(sqlite3.connect(self.ledger)) as db,db:
            db.execute("UPDATE requests SET status='in_flight'")
        with self.assertRaises(ValueError):
            read_usage(self.ledger,self.view)

    def test_tampered_checkpoint(self):
        with closing(sqlite3.connect(self.hosted)) as db,db:
            db.execute("UPDATE stages SET body=? WHERE position=1",(b"{}",))
        with self.assertRaises(ValueError):
            read_checkpoint(self.hosted)

    def test_abstention_and_no_tool(self):
        p=self.pair(ho=self.outputs("hosted","stop"))
        self.assertFalse(p["same_action"])
        self.assertEqual(p["hosted"]["tool_executions"],0)
        self.assertIsNone(p["hosted"]["reference_reproduced"])
        invalid=self.outputs("hosted","stop")
        invalid["investigate"]=self.ho["investigate"]
        with self.assertRaises(ValueError):
            self.pair(ho=invalid)

    def test_reference_difference_reported(self):
        ho=deepcopy(self.ho)
        ho["investigate"]["links"][0]["citation_ids"]=["d"*64]
        p=self.pair(ho=ho)
        self.assertFalse(p["same_evidence"])
        self.assertFalse(p["hosted"]["reference_reproduced"])

    def test_wrong_ledger_path(self):
        other=self.root/"other.sqlite"
        other.write_bytes(self.ledger.read_bytes())
        with self.assertRaises(ValueError):
            export(self.baseline,self.local,self.hosted,other)

    def test_actual_hosted_path_matches_exporter(self):
        # Exercise the actual canonical copy, request builder, reservation and
        # durable dispatcher. Mock only the external HTTPS transport.
        ledger=self.root/"real-path-ledger.sqlite"
        checkpoint=self.root/"real-path-agent.sqlite"
        self.root.chmod(0o700)
        contract=dict(self.hc,budget=[str(ledger),1])
        response=Mock()
        response.status=200
        response.read.return_value=json.dumps({
            "usage":{"prompt_tokens":190,"completion_tokens":13},
            "choices":[{"message":{"content":'{"action":"c1"}'}}]
        }).encode()
        env={"APPSEC_FREE_MODEL":GROQ_MODEL,"GROQ_API_KEY":"fixture-not-a-real-key",
             "APPSEC_HOSTED_OPT_IN":"yes","APPSEC_PUBLIC_BENCHMARK_CONSENT":"yes",
             "APPSEC_GROQ_FREE_CONFIRMED":"yes","APPSEC_HOSTED_MAX_REQUESTS":"1",
             "APPSEC_HOSTED_LEDGER":str(ledger)}
        with patch.dict(os.environ,env), patch("app.sql_selection_provider.http.client.HTTPSConnection") as https:
            connection=https.return_value
            connection.getresponse.return_value=response
            for _ in STAGES:
                state=advance_selection(checkpoint,contract,self.view,self.mapping,
                                        lambda name:[deepcopy(self.link)],
                                        hosted_choose=lambda v:choose_sql(v,GROQ_MODEL))
            self.assertEqual(state["status"],"review_ready")
            self.assertEqual(https.call_count,1)
            self.assertEqual(connection.request.call_count,1)
            body=json.loads(connection.request.call_args.args[2])
        self.assertEqual(body["messages"][1]["content"],canonical(self.view).decode())
        actual_digest=digest(body)
        self.assertNotEqual(actual_digest,digest(request_body(self.view,GROQ_MODEL)))
        result=export(self.baseline,self.local,checkpoint,ledger)["payload"]
        self.assertEqual(result["usage"]["request_sha256"],actual_digest)
        self.assertTrue(result["same_evidence"])

    def test_wrong_inner_serialization_rejected(self):
        wrong=digest(request_body(self.view,GROQ_MODEL))
        self.assertNotEqual(wrong,self.usage["request_sha256"])
        with closing(sqlite3.connect(self.ledger)) as db,db:
            db.execute("UPDATE requests SET digest=?",(wrong,))
        with self.assertRaises(ValueError):
            read_usage(self.ledger,self.view)
