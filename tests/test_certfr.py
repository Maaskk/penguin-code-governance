import json
import tempfile
import unittest
from pathlib import Path
from app.certfr import index,detail,url,manifest_rows
from app.vulnerability_catalog import digest,canonical

ID="CERTFR-2026-AVI-0200"
INDEX=[{"reference":ID,"title":"Avis de sécurité","last_revision_date":"2026-02-24T00:00:00.000000","json_url":"https://untrusted.invalid/","scada":False}]
DETAIL={"reference":ID,"title":"Avis de sécurité","summary":"Résumé","cves":[{"name":"CVE-2026-2749","url":"https://example.invalid"}],
        "affected_systems":[{"description":"Produit","product":{"name":"Example","vendor":{"name":"Vendor"}}}],
        "risks":[{"description":"Risque"}]}

def raw(v):
    return canonical(v).encode()

class CertfrTest(unittest.TestCase):
    def test_index_and_detail(self):
        r=index(raw(INDEX),"avis")[ID]
        self.assertEqual(r["detail_status"],"index_only")
        self.assertEqual(r["cve_ids"],[])
        self.assertEqual(url("avis",ID,detail=True),"https://www.cert.cyber.gouv.fr/avis/"+ID+"/json/")
        d=detail(raw(DETAIL),r)
        self.assertEqual(d["cve_ids"],["CVE-2026-2749"])
        self.assertEqual(d["description"],"Résumé")
        self.assertEqual(d["applicability"],"not_assessed")
        self.assertEqual(d["affected_systems"][0]["vendor"],"Vendor")

    def test_no_inferred_cve_or_wrong_identity(self):
        r=index(raw(INDEX),"avis")[ID]
        self.assertEqual(detail(raw(dict(DETAIL,cves=[],summary="CVE-2026-2749")),r)["cve_ids"],[])
        with self.assertRaises(ValueError):
            detail(raw(dict(DETAIL,reference="CERTFR-2026-AVI-0201")),r)
        with self.assertRaises(ValueError):
            index(raw(INDEX+INDEX),"avis")
        with self.assertRaises(ValueError):
            url("avis","../../bad",detail=True)

    def test_manifest_binds_detail_and_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            (p/"avis-index.json").write_bytes(raw(INDEX))
            (p/(ID+".json")).write_bytes(raw(DETAIL))
            m={"schema":"appsec.certfr-capture.v1","kind":"avis","retrieved_at":"2026-12-08",
               "index_sha256":digest(raw(INDEX)),"selected":[ID],"captured":{ID:digest(raw(DETAIL))},"failed":{}}
            path=p/"manifest.json";path.write_bytes(raw(m))
            meta={}
            self.assertEqual(list(manifest_rows(path,meta))[0][1]["cve_ids"],["CVE-2026-2749"])
            self.assertEqual(meta["detail_captured"],1)
            (p/(ID+".json")).write_bytes(raw(dict(DETAIL,summary="changed")))
            with self.assertRaises(ValueError):
                list(manifest_rows(path,{}))

    def test_alert_close_not_local_decision(self):
        ident="CERTFR-2026-ALE-019"
        row=index(raw([{"reference":ident,"title":"Alerte","last_revision_date":None}]),"alerte")[ident]
        d=detail(raw({"reference":ident,"title":"Alerte","closed_at":"2026-12-08"}),row)
        self.assertEqual(d["closed_at"],"2026-12-08")
        self.assertEqual(d["applicability"],"not_assessed")
