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
        from benchmark.semantic_fixture import fixture,EXPECTED,MARKER
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            root.chmod(0o700)
            doc=fixture(root,"team/repo")
            report,envelope=doc["report"],doc["envelope"]
            key=store.publish(report)
            path="/api/workspace/"+key+"/product-reviews"
            old_key,old_report=self.fixture()
            old_path="/api/workspace/"+old_key+"/product-reviews"
            with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer"):
                self.assertEqual(self.post(old_path,self.receipt_payload(old_report)).status_code,200)
                self.assertEqual(self.post(path,envelope,"reader").status_code,403)
                self.assertEqual(self.post(path,envelope,"other").status_code,403)
                with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer,reader,other"):
                    self.assertEqual(self.post(path,envelope,"reader").status_code,403)
                    self.assertEqual(self.post(path,envelope,"other").status_code,404)
                response=self.post(path,envelope)
                self.assertEqual(response.status_code,200,response.text)
                self.assertEqual(self.post(path,envelope).status_code,200)
                view=self.api.get(path,auth=("reader",self.password)).json()
                self.assertEqual(view["total"],1)
                self.assertEqual({v for c in view["items"][0]["cases"] for v in c["observations"]},EXPECTED)
                self.assertTrue(all(c["applicability"]=="not_assessed" and c["review_required"]
                                    for c in view["items"][0]["cases"]))
                self.assertNotIn(MARKER,json.dumps(view))
                old=self.api.get(old_path,auth=("reader",self.password)).json()
                self.assertEqual(old["items"][0]["cases"][0]["observations"],["weak_digest_literal_only"])
                self.assertEqual(self.api.get(path,auth=("other",self.password)).status_code,404)


    def test_enriched_copy_preserves_original_and_exposes_both_receipts(self):
        from copy import deepcopy
        from benchmark.semantic_fixture import fixture,EXPECTED
        from benchmark.enriched_review import append_receipt,PUBLISHER
        from app.workspace_recovery import backup,restore,file_identity
        from pr_store import table,currentness_table
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); root.chmod(0o700)
            doc=fixture(root,"team/repo")
            report,current=doc["report"],doc["envelope"]
            key=store.publish(report)
            old=deepcopy(current)
            old["receipt"]["runtime_sha256"]="a"*64
            for row in old["receipt"]["cases"]:
                row.update(semantic_status="not_routed",observations=[],citation_ids=[])
            old["sha256"]=digest(old["receipt"])
            path="/api/workspace/"+key+"/product-reviews"
            other_key,other_report=self.fixture()
            with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer"):
                self.assertEqual(self.post(path,old).status_code,200)
                self.assertEqual(self.post("/api/workspace/"+other_key+"/product-reviews",
                                          self.receipt_payload(other_report)).status_code,200)
            with store.database() as db:
                table(db);currentness_table(db)
            source=store.DB
            source.chmod(0o600)
            original=file_identity(source)
            checkpoint=root/"backup";backup(source,checkpoint)
            target=root/"enriched.sqlite";restore(checkpoint,target)
            append_receipt(target,key,report,current,set())
            self.assertEqual(file_identity(source),original)
            self.assertEqual(self.api.get(path,auth=("reader",self.password)).json()["total"],1)
            with patch.object(store,"DB",target):
                view=self.api.get(path,auth=("reader",self.password)).json()
                self.assertEqual(view["total"],2)
                self.assertEqual(view["items"][0]["publisher"],PUBLISHER)
                self.assertEqual(view["items"][0]["receipt_sha256"],current["sha256"])
                self.assertEqual(view["items"][1]["receipt_sha256"],old["sha256"])
                self.assertEqual({v for row in view["items"][0]["cases"] for v in row["observations"]},EXPECTED)
                self.assertEqual(self.api.get(path,auth=("other",self.password)).status_code,404)
            before=file_identity(target)
            with self.assertRaises(ValueError):
                append_receipt(target,key,report,current,set())
            self.assertEqual(file_identity(target),before)
            self.assertEqual(file_identity(source),original)


    def test_r3_v2_publication_scope_replay_and_restriction(self):
        from copy import deepcopy
        from app.dependency_inventory import project
        from test_dependency_inventory import fixture_payloads
        _,report=self.fixture()
        report["dependency_inventory"]=project(fixture_payloads())
        # Use same path for native observation and restricted companion.
        # Fixture payload is rebuilt rather than mutating the validated projection.
        payload=fixture_payloads()
        native=json.loads(payload["trivy"][0])
        native["Results"][0]["Target"]="Example.java"
        payload["trivy"]=(json.dumps(native).encode(),0)
        report["dependency_inventory"]=project(payload)
        key=store.publish(report)
        path="/api/workspace/"+key+"/product-reviews"
        old=self.receipt_payload(report)
        old["receipt"]["total_cases"]=2
        old["receipt"]["deferred_cases"]=1
        old["sha256"]=digest(old["receipt"])
        body=deepcopy(old)
        body["receipt"]["schema"]="appsec.product-review-receipt.v2"
        ident,c=next((i,c) for i,c in case_bindings(report).items() if c["kind"]=="dependency_observation")
        evidence={"status":"verified_assessment","applicability":"not_assessed","review_required":True,
                  "aggregate":"unknown","assessment_sha256":"1"*64,"input_sha256":"2"*64,
                  "catalog_records":1,"policy":"dependency-assessment-identity-time-v3","as_of":None,
                  "reason_counts":{"reviewed_mapping_missing":1}}
        body["receipt"]["cases"].append({"id":ident,"refs":c["refs"],"semantic_status":"not_routed",
             "observations":[],"citation_ids":[],"catalog_receipts":[],"attention":"scanner_priority_review",
             "guidance":"dependency","dependency_intelligence":evidence})
        body["receipt"]["deferred_cases"]=0
        body["sha256"]=digest(body["receipt"])
        with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer,reader,other"):
            self.assertEqual(self.post(path,old).status_code,200)
            self.assertEqual(self.post(path,body,"reader").status_code,403)
            self.assertEqual(self.post(path,body,"other").status_code,404)
            accepted=self.post(path,body)
            self.assertEqual(accepted.status_code,200,accepted.text)
            self.assertEqual(self.post(path,body).json(),accepted.json())
            bad=deepcopy(body)
            bad["receipt"]["cases"][-1]["dependency_intelligence"]["reason_counts"]={"injected_raw_text":1}
            bad["sha256"]=digest(bad["receipt"])
            self.assertEqual(self.post(path,bad).status_code,422)
            items=self.api.get(path,auth=("reader",self.password)).json()["items"]
            self.assertEqual(len(items),2)
            self.assertEqual(items[0]["cases"][-1]["dependency_intelligence"],evidence)
            self.assertNotIn("dependency_intelligence",items[1]["cases"][0])
            self.assertEqual(self.api.get(path,auth=("other",self.password)).status_code,404)
            self.fixture("gitleaks")
            restricted=self.api.get(path,auth=("reader",self.password)).json()["items"][0]["cases"][-1]
            self.assertEqual(restricted["dependency_intelligence"],{"status":"restricted","applicability":"not_assessed","review_required":True})
            self.assertEqual(self.post(path,body).status_code,422)
