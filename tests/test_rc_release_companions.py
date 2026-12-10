import json
from pathlib import Path
import tempfile
import unittest
from app.release_companions import parse_spotbugs,parse_zap,provenance,JAVA,ZAP_TARGET

class ReleaseCompanionsTest(unittest.TestCase):
    def test_xml_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"result.xml"
            raw='<BugCollection version="4.9.3"><BugInstance type="WEAK_MESSAGE_DIGEST_MD5" category="SECURITY" priority="1"><SourceLine classname="DigestFixture" sourcepath="DigestFixture.java" start="4"/></BugInstance></BugCollection>'
            p.write_text(raw)
            self.assertEqual(parse_spotbugs(p,JAVA)[0]["line"],4)
            for bad in (raw.replace("DigestFixture.java","Other.java"),raw.replace('start="4"','start="99"'),"<!DOCTYPE test>"+raw):
                p.write_text(bad)
                with self.assertRaises(ValueError):
                    parse_spotbugs(p,JAVA)

    def test_zap_scope(self):
        d={"@version":"2.17.1","site":[{"@name":ZAP_TARGET,"alerts":[{"pluginid":"10038",
             "riskcode":"2","instances":[{"uri":ZAP_TARGET+"/","method":"GET"}]}]}]}
        self.assertEqual(len(parse_zap(d)),1)
        d["site"][0]["alerts"][0]["instances"][0]["uri"]="http://outside.invalid/"
        with self.assertRaises(ValueError):
            parse_zap(d)

    def test_provenance_binds_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"a.json";p.write_text("{}")
            a=provenance(p,"a"*40)
            p.write_text('{"changed":true}')
            b=provenance(p,"a"*40)
            self.assertNotEqual(a["subject"],b["subject"])
            self.assertFalse(a["predicate"]["production_approved"])
