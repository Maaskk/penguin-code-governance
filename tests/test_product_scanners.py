import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from app.java_pipeline import entries,scan
from app.source_evidence import GitEvidence
from app.gitleaks_scan import normalize
from app.secret_restrictions import validate_secret_sarif,validate_secret_row
from app.review import compare
from app.verify_bundle import verify


def commit(root,files):
    for name,content in files.items():
        f=root/name
        f.parent.mkdir(parents=True,exist_ok=True)
        f.write_text(content)
    def git(*args):
        return subprocess.check_output(["git","-C",str(root),*args],stderr=subprocess.DEVNULL,text=True).strip()
    git("add",".")
    git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","-c","commit.gpgsign=false","commit","-qm","fixture")
    return git("rev-parse","HEAD")


def init(root):
    subprocess.run(["git","init","-q",str(root)],check=True)


def limited_sarif(rows):
    data=normalize(rows,{"Example.java":{"lines":10}},42 if rows else 0)
    data["runs"][0]["invocations"][0]["toolExecutionNotifications"]=[
        {"level":"warning","message":{"text":"Selected tracked files only; repository-wide coverage not established."}}]
    return validate_secret_sarif(data)


class ProductScannerTest(unittest.TestCase):
    def test_immutable_java_scope_and_empty_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"repo";init(root)
            base=commit(root,{"README.md":"fixture"})
            head=commit(root,{"src/Example.java":"class Example {}"})
            (root/"src/Example.java").write_text("uncommitted change")
            rows=entries(GitEvidence(root,head))
            self.assertEqual([r[0] for r in rows],["src/Example.java"])
            self.assertEqual(rows[0][2],len("class Example {}"))
            with patch("app.java_pipeline.check_images") as preflight:
                r=scan(root,base,Path(tmp)/"evidence","base")
                self.assertEqual(r["status"],"no_java_files")
                self.assertEqual(r["scanner_runs"],0)
                preflight.assert_not_called()

    def test_java_limit_blocks_without_scanning(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"repo";init(root)
            head=commit(root,{"A.java":"class A {}","B.java":"class B {}"})
            with patch("app.java_pipeline.MAX_FILES",1),patch("app.java_pipeline.check_images") as preflight:
                r=scan(root,head,Path(tmp)/"evidence","head")
                self.assertEqual(r["status"],"blocked")
                self.assertFalse((Path(tmp)/"evidence/head-pmd.sarif").exists())
                preflight.assert_not_called()

    def test_secret_redaction_scope_and_bundle(self):
        row={"File":"Example.java","StartLine":2,"EndLine":2,"Secret":"FIXTURE_MARKER","Match":"FIXTURE_MARKER"}
        head=limited_sarif([row])
        self.assertNotIn("FIXTURE_MARKER",json.dumps(head))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for side,doc in (("base",limited_sarif([])),("head",head)):
                (root/f"{side}-gitleaks.sarif").write_text(json.dumps(doc))
                (root/f"{side}-gitleaks.exitcode").write_text("0\n")
            coverage={}
            tools,findings=compare(root,["gitleaks"],coverage)
            self.assertEqual(tools,{"gitleaks":"incomplete"})
            self.assertEqual(findings[0]["state"],"Baseline unavailable")
            validate_secret_row(findings[0])
            report={"tools":tools,"findings":findings,"coverage":coverage}
            with zipfile.ZipFile(io.BytesIO(),"w") as archive:
                for f in root.iterdir():
                    archive.write(f,"evidence/"+f.name)
                self.assertIn("verified",verify(archive,report))
                archive.writestr("raw.json","not permitted")
                with self.assertRaises(ValueError):
                    verify(archive,report)

    def test_reject_nonmetadata_sarif(self):
        doc=limited_sarif([{"File":"Example.java","StartLine":2,"EndLine":2}])
        doc["runs"][0]["results"][0]["properties"]={"secret":"fixture"}
        with self.assertRaises(ValueError):
            validate_secret_sarif(doc)

    def test_reject_unrestricted_secret_row(self):
        r={"rule":"secret-candidate","file":"Example.java","line":2,
           "message":"Potential secret exposure; restricted manual review required.",
           "severity":"warning","state":"New"}
        with self.assertRaises(ValueError):
            validate_secret_row(r)
