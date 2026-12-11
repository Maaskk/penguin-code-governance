import unittest
from copy import deepcopy
from app.ci_status import status,run_identity,current_pr,artifact_id,verify_public_status,read

REPO="team/repo"
BASE="a"*40
HEAD="b"*40


class CIStatusTest(unittest.TestCase):
    def setUp(self):
        self.workflow={"id":11,"path":".github/workflows/scan.yml"}
        self.repo={"id":2,"full_name":REPO}
        self.run={"id":100,"workflow_id":11,"name":"Penguin scan","event":"pull_request","status":"completed",
            "conclusion":"success","run_attempt":1,"repository":self.repo,"head_repository":self.repo,
            "head_sha":HEAD,"pull_requests":[{"number":7,"base":{"repo":self.repo,"sha":BASE},
                                                             "head":{"repo":self.repo,"sha":HEAD}}]}
        self.current={"number":7,"state":"open","base":{"repo":self.repo,"sha":BASE},
                       "head":{"repo":self.repo,"sha":HEAD}}
        self.artifact={"id":4,"name":"penguin-complete-2","expired":False,"size_in_bytes":4096}

    def test_projection_only_fixed_fields(self):
        report={"repo":REPO,"commit":HEAD,"tools":{"semgrep":"complete","bandit":"incomplete"},
                "findings":[{"tool":"semgrep","state":"New","message":"PRIVATE_MESSAGE","file":"PRIVATE_PATH"}],
                "dependency_inventory":{"PRIVATE_PACKAGE":"PRIVATE_VERSION"}}
        r=status(report,REPO,7,BASE,HEAD)
        self.assertEqual(r["observation_counts"],{"New":1,"Existing":0,"Baseline unavailable":0})
        self.assertEqual(r["tools"]["pmd"],"not_requested")
        self.assertFalse(r["independently_attested"])
        self.assertNotIn("PRIVATE",str(r))
        with self.assertRaises(ValueError):
            status(dict(report,commit=BASE),REPO,7,BASE,HEAD)

    def test_exact_metadata_and_stale_pr(self):
        scope=run_identity(self.run,self.workflow,REPO)
        self.assertTrue(current_pr(scope,self.current))
        for side in ("base","head"):
            stale=deepcopy(self.current);stale[side]["sha"]="c"*40
            with self.assertRaises(ValueError):
                current_pr(scope,stale)
        for k,v in (("run_attempt",2),("event","push"),("workflow_id",99),
                    ("pull_requests",[]),("head_repository",{"id":3,"full_name":"other/repo"})):
            with self.assertRaises(ValueError):
                run_identity(dict(self.run,**{k:v}),self.workflow,REPO)

    def test_exact_single_artifact_and_size_budget(self):
        self.assertEqual(artifact_id({"total_count":2,"artifacts":[self.artifact,{"name":"penguin-status"}]}),4)
        for a in ([self.artifact,self.artifact],[dict(self.artifact,expired=True)],
                  [dict(self.artifact,size_in_bytes=2**31)],[{"name":"penguin-status"}]):
            with self.assertRaises(ValueError):
                artifact_id({"total_count":len(a),"artifacts":a})
        with self.assertRaises(ValueError):
            artifact_id({"total_count":3,"artifacts":[self.artifact]})


    def test_public_projection_requires_exact_scope_and_one_bounded_status(self):
        scope=run_identity(self.run,self.workflow,REPO)
        row=dict(self.artifact,name="penguin-status")
        listing={"total_count":1,"artifacts":[row]}
        projected=status({"repo":REPO,"commit":HEAD,"tools":{"semgrep":"complete"},"findings":[]},
                         REPO,7,BASE,HEAD)
        self.assertEqual(verify_public_status(scope,listing,projected)["artifact_id"],row["id"])
        for changed in (dict(projected,independently_attested=True),
                        dict(projected,pr=dict(projected["pr"],head="f"*40)),
                        dict(projected,observation_counts={"New":True,"Existing":0,"Baseline unavailable":0}),
                        dict(projected,report={"source":"unexpected"})):
            with self.assertRaises(ValueError):
                verify_public_status(scope,listing,changed)
        for broken in ({"total_count":0,"artifacts":[]},
                       {"total_count":1,"artifacts":[dict(row,size_in_bytes=32768)]},
                       {"total_count":2,"artifacts":[row,self.artifact]}):
            with self.assertRaises(ValueError):
                verify_public_status(scope,broken,projected)

    def test_duplicate_json_keys_reject_before_projection(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            fixture=Path(tmp)/"status.json"
            fixture.write_text('{"status":"skipped","status":"complete"}')
            with self.assertRaises(ValueError):
                read(fixture)
