import unittest
from copy import deepcopy
from app.dependency_correlation import pairs
from app.product_runtime import correlate
from app.dependency_inventory import project
from test_dependency_inventory import fixture_payloads


class DependencyCorrelationTest(unittest.TestCase):
    def setUp(self):
        self.inv=project(fixture_payloads())
        self.v=self.inv["vulnerabilities"][0]
        p=self.v["package"]
        self.e={"tool":"trivy","rule":self.v["vulnerability_id"],"file":self.v["target"],
                "line":1,"severity":"error","state":"Existing","source_ref":"a"*64+"#/runs/0/results/0",
                "location_index":0,"fingerprint":{},
                "message":f"Package: {p['name']}\nInstalled Version: {p['installed_version']}\nVulnerability {self.v['vulnerability_id']}\nSeverity: HIGH\nFixed Version: {p['fixed_version']}\nLink: [fixture](https://example.invalid)"}
        self.r={"id":"fixture","evidence":[self.e]}

    def test_unique_pair_and_evidence_retained(self):
        self.assertEqual(pairs([self.r],self.inv),{self.v["source_ref"]:self.r})
        report={"repo":"fixture/repo","commit":"a"*40,"tools":{"trivy":"complete"},
                "findings":[self.e],"dependency_inventory":self.inv}
        rows=correlate(report)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["relationship"],"unique_reported_package_representation")
        self.assertEqual(len(rows[0]["evidence"]),2)
        self.assertEqual(rows[0]["package"],self.v["package"])
        self.assertEqual(rows[0]["taxonomy"]["cve_ids"],[self.v["vulnerability_id"]])

    def test_conflict_and_duplicate_remain_separate(self):
        for change in ({"file":"other/requirements.txt"},{"severity":"note"},{"rule":"other"},
                       {"message":self.e["message"].replace("Installed Version: ","Installed version: ")}):
            self.assertEqual(pairs([{"id":"other","evidence":[dict(self.e,**change)]}],self.inv),{})
        self.assertEqual(pairs([self.r,{"id":"second","evidence":[self.e]}],self.inv),{})
        inv=deepcopy(self.inv)
        inv["vulnerabilities"].append(dict(self.v,source_ref="other"))
        self.assertEqual(pairs([self.r],inv),{})
        self.assertEqual(pairs([{"id":"multiple","evidence":[self.e,self.e]}],self.inv),{})

    def test_incomplete_trivy_not_linked(self):
        report={"repo":"fixture/repo","commit":"a"*40,"tools":{"trivy":"incomplete"},
                "findings":[self.e],"dependency_inventory":self.inv}
        self.assertEqual(len(correlate(report)),2)
