import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from app.ecosystem import run_sarif,checkov_diagnostics,checkov_location,RELEASES
from app.ecosystem_prepare import database

class CompanionCompatibilityTest(unittest.TestCase):
    def test_zizmor_container_tag(self):
        self.assertEqual(RELEASES["zizmor"][1],"1.33.1")

    def test_checkov_file_output_not_stdout(self):
        def capture(log,image,args,mounts,**kwargs):
            self.assertIn("/out/results.sarif,/out/results.json",args)
            target=next(x[0] for x in mounts if x[1]=="/out")
            (target/"results.sarif").write_text(json.dumps({"version":"2.1.0","runs":[
                {"tool":{"driver":{"name":"Checkov"}},"results":[{"ruleId":"CKV_DOCKER_3",
                 "level":"error","message":{"text":"fixture"},"locations":[{"physicalLocation":{
                    "artifactLocation":{"uri":"Dockerfile"},"region":{"startLine":1}}}]}]}]}))
            (target/"results.json").write_text(json.dumps({"summary":{"passed":1,"failed":1,"skipped":0,"parsing_errors":0},"results":{"failed_checks":[{"check_id":"CKV_DOCKER_3","file_line_range":[1,1],"repo_file_path":"/Dockerfile","file_abs_path":"/src/Dockerfile","file_path":"/Dockerfile"}]}}))
            log.write_text("Human-readable console output")
            return 0
        with tempfile.TemporaryDirectory() as t,patch("app.ecosystem.capture",side_effect=capture):
            root=Path(t)
            rows,receipt,code=run_sarif("checkov","fixture",root,{"Dockerfile":"a"},root/"head.sarif",lambda:None)
            self.assertEqual(receipt["issues"],[])
            self.assertEqual(len(rows),1)
            self.assertEqual(code,0)

    def test_checkov_native_parse_error(self):
        self.assertIn("scanner_parse_error",checkov_diagnostics(
            {"summary":{"passed":1,"failed":0,"skipped":0,"parsing_errors":1}},{"runs":[{"results":[]}]}))

    def test_failed_database_download_leaves_no_partial(self):
        import subprocess
        def fail(cmd,**kwargs):
            p=Path(cmd[cmd.index("--output")+1])
            p.write_bytes(b"incomplete")
            raise subprocess.CalledProcessError(60,cmd)
        with tempfile.TemporaryDirectory() as t,patch("app.ecosystem_prepare.subprocess.run",side_effect=fail):
            p=Path(t)/"cache"/"all.zip"
            with self.assertRaises(subprocess.CalledProcessError):
                database(p)
            self.assertFalse(p.exists())
            self.assertFalse(p.with_suffix(".partial").exists())

    def test_checkov_cwd_relative_path_bound_by_native_record(self):
        result={"ruleId":"CKV_DOCKER_3","locations":[{"physicalLocation":{
            "artifactLocation":{"uri":"src/Dockerfile"},"region":{"startLine":2}}}]}
        row={"check_id":"CKV_DOCKER_3","file_line_range":[2,2],"repo_file_path":"/src/Dockerfile",
             "file_abs_path":"/src/Dockerfile","file_path":"/Dockerfile"}
        def native(r):
            return {"results":{"failed_checks":[r]}}
        self.assertEqual(checkov_location(result,native(row),{"Dockerfile":"hash"}),"Dockerfile")
        for bad in (dict(row,file_abs_path="/etc/Dockerfile"),dict(row,file_path="/other/Dockerfile"),
                    dict(row,repo_file_path="/unrelated/Dockerfile"),dict(row,check_id="wrong")):
            with self.assertRaises(ValueError):
                checkov_location(result,native(bad),{"Dockerfile":"hash"})
        with self.assertRaises(ValueError):
            checkov_location(result,native(row),{"other/Dockerfile":"hash"})
