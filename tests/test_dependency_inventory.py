import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from app.dependency_inventory import project, validate_inventory, FILES
from app.review import compare
from app.verify_bundle import verify


def fixture_payloads():
    package="pkg:pypi/urllib3@1.26.5"
    sbom={"bomFormat":"CycloneDX","specVersion":"1.6","components":[
        {"type":"library","name":"urllib3","version":"1.26.5","purl":package,"bom-ref":"pkg1"}]}
    trivy={"SchemaVersion":2,"Results":[{"Target":"requirements.txt","Type":"pip","Vulnerabilities":[
        {"VulnerabilityID":"CVE-2020-1234","PkgName":"urllib3","InstalledVersion":"1.26.5",
         "FixedVersion":"1.26.6","Severity":"HIGH","CweIDs":["CWE-89"],
         "PkgIdentifier":{"PURL":package},"CVSS":{"nvd":{"V3Score":7.5,"V3Vector":"CVSS:3.1/fixture"},
         "vendor":{"V40Score":8.0,"V40Vector":"CVSS:4.0/fixture"}}}]}]}
    return {k:(json.dumps(v).encode(),0) for k,v in (("sbom",sbom),("trivy",trivy))}


class DependencyInventoryTest(unittest.TestCase):
    def test_exact_candidate_and_scores(self):
        data=validate_inventory(project(fixture_payloads()))
        self.assertEqual(len(data["components"]),1)
        self.assertEqual(len(data["vulnerabilities"]),1)
        self.assertEqual(len(data["candidate_links"]),1)
        self.assertEqual(data["vulnerabilities"][0]["cvss"][1]["version"],"4.0")
        self.assertEqual(data["vulnerabilities"][0]["package"]["installed_version"],"1.26.5")
        self.assertEqual(data["applicability"],"not_assessed")

    def test_missing_failed_and_invalid_not_clean(self):
        for raw,code,status in ((None,1,"missing"),(b"{}",1,"failed"),(b"{}",0,"invalid"),
                                (b'{"SchemaVersion":2,"Results":{}}',0,"invalid")):
            payload=fixture_payloads()
            payload["trivy"]=(raw,code)
            r=validate_inventory(project(payload))
            self.assertEqual(r["artifacts"]["trivy"]["status"],status)
            self.assertEqual(r["vulnerabilities"],[])
            self.assertTrue(r["review_required"])

    def test_ambiguous_and_name_only_not_linked(self):
        payload=fixture_payloads()
        doc=json.loads(payload["sbom"][0])
        doc["components"].append(dict(doc["components"][0],**{"bom-ref":"pkg2"}))
        payload["sbom"]=(json.dumps(doc).encode(),0)
        self.assertEqual(project(payload)["candidate_links"],[])
        doc["components"]=[dict(doc["components"][0],purl="pkg:pypi/urllib3@9.9")]
        payload["sbom"]=(json.dumps(doc).encode(),0)
        self.assertEqual(project(payload)["candidate_links"],[])

    def test_validation_rejects_tampered_link_or_score(self):
        for change in (lambda d:d["candidate_links"][0].update(component_ref="fake"),
                       lambda d:d["vulnerabilities"][0]["cvss"][0].update(score=11),
                       lambda d:d["components"][0].update(purl="https://example.invalid")):
            data=project(fixture_payloads())
            change(data)
            with self.assertRaises(ValueError):
                validate_inventory(data)

    def test_bundle_rebuild_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            result={"ruleId":"fixture","message":{"text":"fixture"}}
            for side,rows in (("base",[]),("head",[result])):
                (p/f"{side}-semgrep.sarif").write_text(json.dumps({"runs":[{"results":rows}]}))
                (p/f"{side}-semgrep.exitcode").write_text("0")
            coverage={}
            status,rows=compare(p,["semgrep"],coverage)
            payload=fixture_payloads()
            report={"tools":status,"findings":rows,"coverage":coverage,"dependency_inventory":project(payload)}
            with zipfile.ZipFile(io.BytesIO(),"w") as z:
                for f in p.iterdir():
                    z.write(f,"evidence/"+f.name)
                for kind,name in FILES.items():
                    z.writestr("evidence/"+name,payload[kind][0])
                    z.writestr("evidence/"+str(Path(name).with_suffix(".exitcode")),"0")
                self.assertIn("verified",verify(z,report))
                report["findings"][0]["state"]="Existing"
                with self.assertRaises(ValueError):
                    verify(z,report)
                report["findings"][0]["state"]="New"
                report["dependency_inventory"]["components"][0]["name"]="altered"
                with self.assertRaises(ValueError):
                    verify(z,report)
                report.pop("dependency_inventory")
                with self.assertRaises(ValueError):
                    verify(z,report)
