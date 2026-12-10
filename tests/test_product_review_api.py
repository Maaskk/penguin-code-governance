import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import test_workspace_api
import store
from app.review import compare
from app.product_receipt import binding,digest,case_bindings
from test_product_scanners import limited_sarif


class ProductReviewAPI(unittest.TestCase):
    setUp=test_workspace_api.WorkspaceAPI.setUp
    post=test_workspace_api.WorkspaceAPI.post

    def fixture(self,tool="semgrep"):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for side in ("base","head"):
                if tool=="gitleaks":
                    doc=limited_sarif([] if side=="base" else [{"File":"Example.java","StartLine":7,"EndLine":7}])
                else:
                    doc={"runs":[{"results":[] if side=="base" else [{"ruleId":"weak-java-digest","level":"warning","message":{"text":"fixture"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"Example.java"},"region":{"startLine":7}}}]}]}]}
                p=root/f"{side}-{tool}.sarif";p.write_text(json.dumps(doc));p.with_suffix(".exitcode").write_text("0")
            coverage={}
            tools,findings=compare(root,[tool],coverage)
        report=dict(repo="team/repo",commit="a"*40,title="Verified format fixture",tools=tools,findings=findings,coverage=coverage)
        key=store.publish(report)
        return key,report

    def receipt_payload(self,report):
        ident,c=next(iter(case_bindings(report).items()))
        body={"schema":"appsec.product-review-receipt.v1","repo":report["repo"],"commit":report["commit"],
              "report_binding":binding(report),"bundle_sha256":"a"*64,"catalog_sha256":"b"*64,
              "snapshot":"c"*64,"runtime_sha256":"d"*64,"total_cases":1,"deferred_cases":0,"review_required":True,
              "cases":[{"id":ident,"refs":c["refs"],"semantic_status":"syntactic_observation",
                        "observations":["weak_digest_literal_only"],"citation_ids":["e"*64],
                        "catalog_receipts":[],"attention":"scanner_priority_review","guidance":"digest"}]}
        return {"sha256":digest(body),"receipt":body}

    def test_authorization_binding_replay_and_redaction(self):
        key,report=self.fixture()
        path="/api/workspace/"+key+"/product-reviews"
        body=self.receipt_payload(report)
        self.assertEqual(self.post(path,body).status_code,403)
        with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer,other,reader"):
            self.assertEqual(self.post(path,body,"reader").status_code,403)
            self.assertEqual(self.post(path,body,"other").status_code,404)
            first=self.post(path,body)
            self.assertEqual(first.status_code,200,first.text)
            self.assertEqual(self.post(path,body).json(),first.json())
            changed=json.loads(json.dumps(body))
            changed["receipt"]["cases"][0]["refs"][0]["location_index"]=9
            changed["sha256"]=digest(changed["receipt"])
            self.assertEqual(self.post(path,changed).status_code,422)
            self.assertEqual(self.post(self.base+"/product-reviews",body).status_code,422)
            view=self.api.get(path,auth=("reader",self.password)).json()
            self.assertEqual(view["total"],1)
            self.assertEqual(view["items"][0]["cases"][0]["observations"],["weak_digest_literal_only"])
            self.assertEqual(self.api.get(path,auth=("other",self.password)).status_code,404)
            self.assertEqual(self.api.get(path).status_code,401)
            with patch.dict(os.environ,PENGUIN_AUTH="tunnel"):
                self.assertEqual(self.api.get(path).status_code,403)
            self.fixture("gitleaks")
            view=self.api.get(path,auth=("reader",self.password)).json()["items"][0]["cases"][0]
            self.assertEqual(view["semantic_status"],"restricted")
            self.assertEqual(view["citation_ids"],[])
            self.assertEqual(view["observations"],[])
            self.assertEqual(self.post(path,body).status_code,422)

    def test_unsupported_fields_and_forged_scope(self):
        key,report=self.fixture()
        path="/api/workspace/"+key+"/product-reviews"
        with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer"):
            for field,value in (("repo","other/repo"),("total_cases",2),("decision","confirmed")):
                body=self.receipt_payload(report)
                body["receipt"][field]=value
                body["sha256"]=digest(body["receipt"])
                self.assertEqual(self.post(path,body).status_code,422)


    def test_current_worker_new_observations_through_scoped_api(self):
        """Synthetic scanner artifact; real worker, Git citations and HTTP API."""
        import sqlite3
        import zipfile
        from app.product_runtime import run
        from app.product_receipt import build,validate
        from test_product_scanners import init,commit
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            checkout=root/"repo"
            init(checkout)
            rev=commit(checkout,{"example.py":"import urllib.request\nurllib.request.urlopen(url)\npassword = 'SYNTHETIC_ONLY_VALUE'\n",
                                 "Dockerfile":"FROM fixture\nRUN echo hello\n"})
            evidence=root/"evidence";evidence.mkdir()
            def alert(rule,path,line):
                return {"ruleId":rule,"level":"warning","message":{"text":"fixture"},
                        "locations":[{"physicalLocation":{"artifactLocation":{"uri":path},
                        "region":{"startLine":line}}}]}
            rows={"bandit":[alert("B310","example.py",2),alert("B105","example.py",3)],
                  "trivy-iac":[alert("DS-0002","Dockerfile",1),alert("DS-0026","Dockerfile",2)]}
            for tool,results in rows.items():
                for side in ("base","head"):
                    p=evidence/f"{side}-{tool}.sarif"
                    p.write_text(json.dumps({"runs":[{"results":results if side=="head" else []}]}))
                    p.with_suffix(".exitcode").write_text("0")
            coverage={}
            tools,findings=compare(evidence,list(rows),coverage)
            report={"repo":"team/repo","commit":rev,"title":"Synthetic semantic receipt",
                    "tools":tools,"findings":findings,"coverage":coverage}
            bundle=root/"bundle.zip"
            with zipfile.ZipFile(bundle,"w") as archive:
                archive.writestr("report.json",json.dumps(report))
                for p in evidence.iterdir():
                    archive.write(p,"evidence/"+p.name)
            catalog=root/"catalog.sqlite"
            with sqlite3.connect(catalog) as db:
                db.execute("CREATE TABLE metadata(snapshot TEXT PRIMARY KEY)")
                db.execute("INSERT INTO metadata VALUES(?)",("a"*64,))
                db.execute("CREATE TABLE sources(name TEXT PRIMARY KEY,body TEXT)")
                db.execute("CREATE TABLE entries(kind TEXT,id TEXT,source TEXT,title TEXT,body TEXT,PRIMARY KEY(kind,id,source))")
                db.execute("CREATE TABLE catalog_links(kind TEXT,target TEXT,id TEXT,source TEXT,PRIMARY KEY(kind,target,id,source))")
            result=run(bundle,catalog,root/"runtime.sqlite","team/repo",rev,checkout=checkout)
            self.assertEqual(result["status"],"review_ready")
            envelope=build(result)
            validate(envelope,report)
            expected={"urlopen_named_call","password_like_literal","docker_stage_user_missing",
                      "docker_stage_healthcheck_missing"}
            self.assertEqual({v for c in envelope["receipt"]["cases"] for v in c["observations"]},expected)
            self.assertTrue(all(c["semantic_status"]=="syntactic_observation" and c["citation_ids"]
                                for c in envelope["receipt"]["cases"]))
            self.assertNotIn("SYNTHETIC_ONLY_VALUE",json.dumps(result))
            key=store.publish(report)
            path="/api/workspace/"+key+"/product-reviews"
            old_key,old_report=self.fixture()
            old_path="/api/workspace/"+old_key+"/product-reviews"
            with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer"):
                self.assertEqual(self.post(old_path,self.receipt_payload(old_report)).status_code,200)
                self.assertEqual(self.post(path,envelope,"reader").status_code,403)
                self.assertEqual(self.post(path,envelope,"other").status_code,404)
                self.assertEqual(self.post(path,envelope).status_code,200)
                self.assertEqual(self.post(path,envelope).status_code,200)
                view=self.api.get(path,auth=("reader",self.password)).json()
                self.assertEqual(view["total"],1)
                self.assertEqual({v for c in view["items"][0]["cases"] for v in c["observations"]},expected)
                self.assertTrue(all(c["applicability"]=="not_assessed" and c["review_required"]
                                    for c in view["items"][0]["cases"]))
                self.assertNotIn("SYNTHETIC_ONLY_VALUE",json.dumps(view))
                old=self.api.get(old_path,auth=("reader",self.password)).json()
                self.assertEqual(old["items"][0]["cases"][0]["observations"],["weak_digest_literal_only"])
                self.assertEqual(self.api.get(path,auth=("other",self.password)).status_code,404)
