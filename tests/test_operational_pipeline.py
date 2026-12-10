import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from app.durable_workflow import encode,digest
from app.operational_scan import TOOLS,tree,selected_tree,materialize,bounded_process
from app.operational_pipeline import run,STAGES,checked_review
from app.product_export import dry_run
from app.product_runtime import hashfile
from app.remediation_observations import compare
from app.gitleaks_scan import normalize
from app.review import read_scan
from test_product_scanners import init,commit

REPO="synthetic/operational-fixture"
SECRET_PATH="credential.txt"
MARKER="PENGUIN_TEST_TOKEN_"+"A1"*12


def sarif(tool,results):
    return {"version":"2.1.0","runs":[{"tool":{"driver":{"name":tool}},
        "invocations":[{"executionSuccessful":True}],"results":results}]}


def finding(rule,path="demo.py",line=3):
    return {"ruleId":rule,"level":"warning","message":{"text":"fixture scanner message not exported"},
            "locations":[{"physicalLocation":{"artifactLocation":{"uri":path},
                                             "region":{"startLine":line}}}]}


class OperationalPipelineTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.root.chmod(0o700)
        self.checkout=self.root/"repo"
        init(self.checkout)
        def revision(alg,secret):
            return commit(self.checkout,{"demo.py":f"import hashlib\ndef f(data):\n    return hashlib.{alg}(data)\n",
                   "Example.java":"class Example {}\n",SECRET_PATH:secret+"\n",".semgrepignore":"demo.py\n"})
        base=revision("sha256","ordinary")
        head=revision("md5",MARKER)
        fixed=revision("sha512","rotated fixture")
        self.revisions={"baseline":base,"introduced":head,"corrected":fixed}
        self.catalog=self.root/"catalog.sqlite"
        with sqlite3.connect(self.catalog) as db:
            db.execute("CREATE TABLE metadata(snapshot TEXT PRIMARY KEY)")
            db.execute("INSERT INTO metadata VALUES(?)",("a"*64,))
            db.execute("CREATE TABLE sources(name TEXT PRIMARY KEY,body TEXT)")
            db.execute("CREATE TABLE entries(kind TEXT,id TEXT,source TEXT,title TEXT,body TEXT,PRIMARY KEY(kind,id,source))")
            db.execute("CREATE TABLE catalog_links(kind TEXT,target TEXT,id TEXT,source TEXT,PRIMARY KEY(kind,target,id,source))")
        self.job=self.root/"job";self.job.mkdir(mode=0o700)
        self.policy={"fixture":"mocked scanner process only"}
        self.calls=[]

    def fake_scan(self,checkout,rev,paths,out,policy,cache,*,synthetic):
        self.calls.append(rev)
        out.mkdir(mode=0o700)
        source,rows=tree(checkout,rev)
        selected,omitted=selected_tree(rows,set(paths))
        with tempfile.TemporaryDirectory() as tmp:
            manifest=materialize(source,selected,Path(tmp)/"src")
        introduced=rev==self.revisions["introduced"]
        for t in TOOLS:
            rs=[finding("review-md5")] if t=="semgrep" and introduced else []
            (out/(t+".sarif")).write_bytes(encode(sarif(t,rs)))
            (out/(t+".exitcode")).write_text("0\n")
        for name,doc in (("trivy.native.json",{"SchemaVersion":2,"Results":[]}),
                         ("dependencies.cdx.json",{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]})):
            p=out/name;p.write_bytes(encode(doc));p.with_suffix(".exitcode").write_text("0\n")
        rows=[{"File":SECRET_PATH,"StartLine":1,"EndLine":1,"Secret":MARKER}] if introduced else []
        safe=normalize(rows,{SECRET_PATH:{"lines":1}},42 if introduced else 0)
        safe["runs"][0]["invocations"][0]["toolExecutionNotifications"]=[
            {"level":"warning","message":{"text":"Selected tracked files only; repository-wide coverage not established."}}]
        (out/"secret.sarif").write_bytes(encode(safe));(out/"secret.exitcode").write_text("0\n")
        r={"schema":"appsec.operational-scan.v1","commit":rev,"policy":digest(encode(policy)),
           "selected":manifest,"omitted":omitted,"secret_scope":paths,
           "secret_status":"selected_scope_scanned","secret_observations":len(rows),
           "scanner_invocations":8,"coverage":{t:read_scan(out/(t+".sarif"))[1] for t in TOOLS},
           "artifacts":{f.name:hashfile(f) for f in out.iterdir()}}
        (out/"scan.json").write_bytes(encode(r))
        return r

    def invoke(self):
        with patch("app.operational_pipeline.policy_binding",return_value=self.policy), \
             patch("app.operational_pipeline.scan_revision",side_effect=self.fake_scan):
            return run(self.job,self.checkout,REPO,self.revisions,[SECRET_PATH],self.catalog,
                       "sha256:"+"b"*64,self.root,synthetic=True)

    def test_immutable_scope_and_no_scanner_controls(self):
        source,rows=tree(self.checkout,self.revisions["introduced"])
        selected,omitted=selected_tree(rows,{SECRET_PATH})
        self.assertEqual(omitted[SECRET_PATH],"explicit_secret_scope_excluded")
        self.assertEqual(omitted[".semgrepignore"],"scanner_control_file")
        (self.checkout/"demo.py").write_text("uncommitted")
        dest=self.root/"staged"
        materialize(source,selected,dest)
        self.assertIn("hashlib.md5",(dest/"demo.py").read_text())
        self.assertFalse((dest/SECRET_PATH).exists())
        self.assertFalse((dest/".semgrepignore").exists())

    def test_real_runtime_bundle_receipt_and_replay_with_mock_scanners(self):
        first=self.invoke()
        self.assertEqual(first["status"],"review_ready", (self.job/"failure.json").read_text() if (self.job/"failure.json").exists() else first["completed"])
        self.assertEqual(first["completed"],list(STAGES))
        self.assertEqual(len(self.calls),3)
        self.assertEqual(first["new_scanner_invocations"],24)
        self.assertEqual(first["outputs"]["remediation"]["ordinary_status_counts"],{"not_reobserved_after_source_change":1})
        self.assertEqual(first["outputs"]["remediation"]["secret_scope"],{"before":1,"after":0,"automatic_closure":False})
        self.assertEqual(first["outputs"]["review_introduced"]["ordinary"]["semantic_observations"],1)
        self.assertEqual(first["outputs"]["review_corrected"]["ordinary"]["cases"],0)
        self.assertEqual(first["outputs"]["review_introduced"]["restricted"]["cases"],1)
        self.assertEqual(first["outputs"]["release_dossier"]["export_files"][0]["tool"],"semgrep")
        self.assertNotIn("fixture scanner message",(self.job/"dojo-dry-run/semgrep.sarif").read_text())
        for f in self.job.rglob("*.zip"):
            with zipfile.ZipFile(f) as z:
                self.assertTrue(all(MARKER.encode() not in z.read(x) for x in z.namelist()))
        again=self.invoke()
        self.assertEqual(again["executed_stages_this_invocation"],[])
        self.assertEqual(again["new_scanner_invocations"],0)
        self.assertEqual(first["outputs"],again["outputs"])
        self.assertEqual(len(self.calls),3)
        with (self.job/"introduced/semgrep.sarif").open("ab") as f:
            f.write(b" ")
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(len(self.calls),3)

    def test_non_direct_revision_chain_rejected(self):
        self.revisions["baseline"],self.revisions["introduced"]=self.revisions["introduced"],self.revisions["baseline"]
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.calls,[])

    def test_failed_stage_not_retried(self):
        with patch("app.operational_pipeline.policy_binding",return_value=self.policy), \
             patch("app.operational_pipeline.scan_revision",side_effect=OSError) as mocked:
            args=(self.job,self.checkout,REPO,self.revisions,[SECRET_PATH],self.catalog,"sha256:"+"b"*64,self.root)
            a=run(*args,synthetic=True)
            b=run(*args,synthetic=True)
        self.assertEqual(a["status"],"failed")
        self.assertEqual(b["status"],"failed")
        self.assertIsNone(a["new_scanner_invocations"])
        mocked.assert_called_once()

    def test_remediation_abstains_on_ambiguity_or_missing_scope(self):
        before={"repo":REPO,"commit":"a","tools":{"semgrep":"complete"},
                "findings":[{"tool":"semgrep","rule":"r","file":"demo.py","source_ref":"old"}]}
        after={"repo":REPO,"commit":"b","tools":{"semgrep":"complete"},"findings":[]}
        old={"commit":"a","policy":"p","secret_scope":[],"selected":{"demo.py":"old"}}
        new={"commit":"b","policy":"p","secret_scope":[],"selected":{"demo.py":"new"}}
        self.assertEqual(compare(before,after,old,new)["observations"][0]["status"],"not_reobserved_after_source_change")
        self.assertEqual(compare(before,after,old,dict(new,selected={}))["observations"][0]["status"],"inconclusive")
        self.assertEqual(compare(before,dict(after,tools={"semgrep":"incomplete"}),old,new)["observations"][0]["status"],"inconclusive")
        self.assertEqual(compare(dict(before,findings=before["findings"]*2),after,old,new)["observations"][0]["status"],"ambiguous_occurrences")
        with self.assertRaises(ValueError):
            compare(before,after,old,dict(new,policy="different"))

    def test_export_private_block_and_metadata_only(self):
        private={"repo":"private/repo"}
        self.assertEqual(dry_run(private,self.root/"forbidden",synthetic=True)["status"],"not_authorized_for_export")
        self.assertFalse((self.root/"forbidden").exists())
        report={"repo":REPO,"commit":"a"*40,"tools":{"semgrep":"complete","pmd":"incomplete"},
                "coverage":{},"findings":[{"tool":"semgrep","rule":"r","file":"demo.py","line":1,
                   "severity":"warning","message":MARKER,"source_ref":"private_ref"}]}
        result=dry_run(report,self.root/"export",synthetic=True)
        self.assertEqual(result["network_requests"],0)
        self.assertEqual(result["fields"]["close_old_findings"],"false")
        self.assertNotIn(MARKER,(self.root/"export/semgrep.sarif").read_text())
        self.assertNotIn("private_ref",(self.root/"export/semgrep.sarif").read_text())
        with self.assertRaises(ValueError):
            dry_run(dict(report,findings=[dict(report["findings"][0],file=SECRET_PATH)]),self.root/"bad",synthetic=True)


    def test_stream_output_bound_and_timeout(self):
        okay=self.root/"okay"
        self.assertEqual(bounded_process([sys.executable,"-c","import sys;sys.stdout.write('abc')"],
                                         okay,limit=3,timeout=5),0)
        self.assertEqual(okay.read_bytes(),b"abc")
        over=self.root/"over"
        with self.assertRaises(ValueError):
            bounded_process([sys.executable,"-c","import sys;sys.stdout.write('x'*10000)"],
                            over,limit=32,timeout=5)
        self.assertLessEqual(over.stat().st_size,32)
        with self.assertRaises(subprocess.TimeoutExpired):
            bounded_process([sys.executable,"-c","import time;time.sleep(5)"],
                            self.root/"slow",limit=32,timeout=0.2)


    def test_historical_stage_matrix_rejects_changed_json_without_writes(self):
        from benchmark.intelligence_bundle_matrix import check_pipeline
        from app.workspace_recovery import file_identity
        first=self.invoke()
        self.assertEqual(first["status"],"review_ready")
        path=self.job/"pipeline.sqlite"
        before=file_identity(path)
        with patch("benchmark.intelligence_bundle_matrix.ACCEPTED_SNAPSHOT","a"*64):
            contract,checksum=check_pipeline(self.job,first)
            self.assertEqual(checksum,before["sha256"])
            self.assertEqual(contract["revisions"],self.revisions)
            first["outputs"]["review_introduced"]["ordinary"]["observations"]+=1
            with self.assertRaises(ValueError):
                check_pipeline(self.job,first)
        self.assertEqual(file_identity(path),before)
        self.assertEqual(len(self.calls),3)
