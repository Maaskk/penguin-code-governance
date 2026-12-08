import gzip
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import zipfile
from app.bulk_intelligence import array_members,nvd_meta,nvd_rows,epss_rows,capec_rows,osv_rows,import_sources
from app.vulnerability_catalog import Catalog,canonical


class BulkIntelligenceTest(unittest.TestCase):
    def test_stream_large_and_trailing(self):
        data={"version":"2.0","vulnerabilities":[{"value":"x"*150000},{"value":2}],"totalResults":2}
        meta={}
        self.assertEqual(list(array_members(io.StringIO(json.dumps(data)),"vulnerabilities",meta)),data["vulnerabilities"])
        self.assertEqual(meta,{"version":"2.0","totalResults":2})
        for raw in ('{"vulnerabilities":[1,]}','{"vulnerabilities":[]} garbage','{"vulnerabilities":[],"vulnerabilities":[]}'):
            with self.assertRaises(ValueError):
                list(array_members(io.StringIO(raw),"vulnerabilities",{}))

    def test_nvd_meta_and_configuration(self):
        record={"id":"CVE-2021-44228","vulnStatus":"Analyzed","published":"2021-12-10","lastModified":"2026-12-01",
                "descriptions":[{"lang":"en","value":"fixture"}],"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[]}]}]}
        raw=json.dumps({"version":"2.0","totalResults":1,"vulnerabilities":[{"cve":record}]}).encode()
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"feed.gz"
            path.write_bytes(gzip.compress(raw))
            meta=nvd_meta(("lastModifiedDate:2026-12-08T00:00:00+00:00\nsize:"+str(len(raw))+
                 "\ngzSize:"+str(path.stat().st_size)+"\nsha256:"+hashlib.sha256(raw).hexdigest()).encode())
            rows=list(nvd_rows(path,meta,2021))
            self.assertEqual(rows[0][1]["configurations"],record["configurations"])
            with self.assertRaises(ValueError):
                list(nvd_rows(path,dict(meta,sha256="0"*64),2021))
            with self.assertRaises(ValueError):
                list(nvd_rows(path,meta,2022))

    def test_epss_capec_osv(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            path=root/"epss.gz"
            path.write_bytes(gzip.compress(b"#model_version:v2026.06.15,score_date:2026-12-08\ncve,epss,percentile\nCVE-2021-44228,0.9,0.99\n"))
            meta={}
            self.assertEqual(list(epss_rows(path,meta))[0][1]["probability"],0.9)
            self.assertEqual(meta["version"],"2026-12-08")
            path=root/"capec.zip"
            with zipfile.ZipFile(path,"w") as z:
                z.writestr("capec_v3.9.xml",'<Attack_Pattern_Catalog Version="3.9"><Attack_Patterns><Attack_Pattern ID="66" Name="Fixture"><Description>Fixture</Description><Related_Weaknesses><Related_Weakness CWE_ID="89"/></Related_Weaknesses></Attack_Pattern></Attack_Patterns></Attack_Pattern_Catalog>')
            self.assertEqual(list(capec_rows(path,{}))[0][1]["related_cwe_ids"],["CWE-89"])
            path=root/"osv.zip"
            record={"id":"GHSA-abcd-efgh-ijkl","modified":"2026-12-08","aliases":["CVE-2021-44228"],"withdrawn":"2026-12-08"}
            with zipfile.ZipFile(path,"w") as z:
                for prefix in ("Maven","Other"):
                    z.writestr(prefix+"/"+record["id"]+".json",json.dumps(record))
            self.assertEqual(len(list(osv_rows(path,{}))),1)

    def test_atomic_source_refresh_and_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            previous=root/"old.sqlite"
            with sqlite3.connect(previous) as db:
                db.execute("CREATE TABLE metadata(snapshot TEXT PRIMARY KEY)")
                db.execute("INSERT INTO metadata VALUES('old')")
                db.execute("CREATE TABLE sources(name TEXT PRIMARY KEY,body TEXT NOT NULL)")
                db.execute("INSERT INTO sources VALUES('cve-list',?)",(canonical({"name":"cve-list","count":1}),))
                db.execute("CREATE TABLE entries(kind TEXT,id TEXT,source TEXT,title TEXT,body TEXT,PRIMARY KEY(kind,id,source))")
                db.execute("INSERT INTO entries VALUES('advisories','CVE-2021-44228','cve-list','fixture','{}')")
            raw=root/"raw";raw.write_bytes(b"fixture")
            row={"id":"GHSA-abcd-efgh-ijkl","title":"Fixture","aliases":["CVE-2021-44228"]}
            def job(rows):
                return {"name":"osv-bulk","kind":"osv","url":"https://example.invalid","path":raw,
                        "minimum":1,"retrieved_at":"2026-12-08","rows":lambda meta:iter(rows)}
            first=root/"first.sqlite"
            r=import_sources(previous,first,[job([("osv",row)])])
            self.assertEqual(r["sources"][0]["status"],"imported")
            self.assertEqual(Catalog(first).related("osv","CVE-2021-44228")["total"],1)
            raw.write_bytes(b"changed")
            second=root/"second.sqlite"
            r=import_sources(first,second,[job([("osv",row),("osv",row)])])
            self.assertEqual(r["sources"][0]["status"],"failed")
            self.assertEqual(Catalog(second).related("osv","CVE-2021-44228")["total"],1)
            self.assertEqual(Catalog(previous).related("osv","CVE-2021-44228")["status"],"relation_index_unavailable")
