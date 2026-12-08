import json
from pathlib import Path
import tempfile
import unittest
import zipfile
from app.cve_mirror import project,import_archive,file_digest
from app.vulnerability_catalog import Catalog,build
from test_vulnerability_catalog import fixture_inputs


def record(ident,state="PUBLISHED"):
    return json.dumps({"dataType":"CVE_RECORD","dataVersion":"5.1",
        "cveMetadata":{"cveId":ident,"state":state},
        "containers":{"cna":{"title":"Fixture vulnerability","descriptions":[{"lang":"en","value":"Example description"}],
           "problemTypes":[{"descriptions":[{"cweId":"CWE-89"}]}],
           "providerMetadata":{"shortName":"fixture"},"metrics":[{"cvssV3_1":{"version":"3.1","baseScore":7.5,"vectorString":"fixture"}}]}}}).encode()


class CveMirrorTest(unittest.TestCase):
    def test_projection_preserves_attribution(self):
        r=project(record("CVE-2020-1234"),"CVE-2020-1234")
        self.assertEqual(r["cwe_ids"],["CWE-89"])
        self.assertEqual(r["cvss"][0]["source"]["short_name"],"fixture")
        self.assertEqual(r["applicability"],"not_assessed")
        with self.assertRaises(ValueError):
            project(record("CVE-2020-1234"),"CVE-2020-1235")

    def test_merge_snapshot_and_rejected_separation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            prior=build(p/"base.sqlite",fixture_inputs(),"2026-01-01")
            with zipfile.ZipFile(p/"archive.zip","w") as z:
                z.writestr("cves/2020/1xxx/CVE-2020-1234.json",record("CVE-2020-1234"))
                z.writestr("cves/2020/1xxx/CVE-2020-1235.json",record("CVE-2020-1235","REJECTED"))
            sha=file_digest(p/"archive.zip")
            r=import_archive(p/"base.sqlite",p/"archive.zip",p/"new.sqlite",expected_sha=sha,minimum=1,expected_snapshot=prior["snapshot"])
            c=Catalog(p/"new.sqlite")
            self.assertEqual((r["published"],r["nonpublished"]),(1,1))
            self.assertEqual(c.query("advisories",q="Example description")["total"],1)
            self.assertEqual(c.query("advisories",exact="CVE-2020-1235")["total"],0)
            self.assertEqual(c.query("cve_records",exact="CVE-2020-1235")["total"],1)
            self.assertEqual(c.query("weaknesses",exact="CWE-89")["total"],1)
            self.assertEqual(Catalog(p/"base.sqlite").sources()["snapshot"],prior["snapshot"])
            with self.assertRaises(ValueError):
                import_archive(p/"base.sqlite",p/"archive.zip",p/"bad.sqlite",expected_sha="0"*64,minimum=1,expected_snapshot=prior["snapshot"])
            self.assertFalse((p/"bad.sqlite").exists())

    def test_duplicate_record_fails_without_partial_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            prior=build(p/"base.sqlite",fixture_inputs(),"2026-01-01")
            with zipfile.ZipFile(p/"archive.zip","w") as z:
                for prefix in ("a","b"):
                    z.writestr(prefix+"/CVE-2020-1234.json",record("CVE-2020-1234"))
            with self.assertRaises(ValueError):
                import_archive(p/"base.sqlite",p/"archive.zip",p/"new.sqlite",expected_sha=file_digest(p/"archive.zip"),minimum=1,expected_snapshot=prior["snapshot"])
            self.assertFalse((p/"new.sqlite").exists())
