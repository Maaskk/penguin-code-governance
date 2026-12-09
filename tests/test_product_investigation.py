import hashlib
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
from app.product_investigation import python_observation,inspect_case,java_observation
from app.product_runtime import source_anchor,compact_record
from app.source_evidence import GitEvidence
from app.product_governance import context,guidance
from test_product_scanners import init,commit


class ProductInvestigationTest(unittest.TestCase):
    def test_python_routes_and_ambiguity(self):
        for code,route,expected in (
            ("assert ok","assert","assert_statement"),
            ("hashlib.md5(data)","digest","weak_digest_named_call"),
            ("subprocess.run(arg,shell=True)","shell","shell_true"),
            ("yaml.load(data,Loader=yaml.Loader)","yaml","yaml_loader_named"),
            ("pickle.loads(data)","pickle","pickle_load_named"),
            ("eval(data)","eval","eval_named_call"),
            ("requests.get(url,verify=False)","tls","tls_verify_false"),
            ("cursor.execute(a+b)","sql","sql_plus_expression"),
            ("tempfile.mktemp()","temp","temporary_name_call")):
            with self.subTest(route=route):
                self.assertEqual(python_observation(code.encode(),1,route),(expected,1,1))
        self.assertIsNone(python_observation(b"assert a; assert b",1,"assert"))
        self.assertIsNone(python_observation(b"subprocess.run(arg,shell=False)",1,"shell"))

    def test_immutable_source_and_secret_restriction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"repo";init(root)
            rev=commit(root,{"demo.py":"assert marker\n"})
            (root/"demo.py").write_text("print('uncommitted')\n")
            src=GitEvidence(root,rev)
            case={"id":"fixture","kind":"scanner_finding","file":"demo.py","line":1,
                  "evidence":[{"tool":"semgrep","rule":"review-python-assert"}]}
            anchor=source_anchor(src,case,set())
            r=inspect_case(src,case,anchor)
            self.assertEqual(r["observations"],["assert_statement"])
            self.assertNotIn("marker",str(r))
            self.assertEqual(inspect_case(src,case,anchor,allowed=False)["status"],"budget_deferred")
            with patch.object(src,"lookup",side_effect=AssertionError("restricted")):
                self.assertEqual(inspect_case(src,case,{"status":"restricted"})["status"],"restricted")

    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"),"JDK required")
    def test_java_literal_and_named_call(self):
        raw=b'class Demo { String x="MD5"; }\n'
        self.assertEqual(java_observation(raw,1,"digest"),(("weak_digest_literal_only",1,1),[]))
        raw=b'class Demo { Object f() { return MessageDigest.getInstance("MD5"); } }\n'
        self.assertEqual(java_observation(raw,1,"digest"),(("weak_digest_named_call",1,1),[]))
        raw=b'class Demo { void f() { stmt.executeQuery("select "+value); } }\n'
        self.assertEqual(java_observation(raw,1,"sql")[0],("sql_plus_expression",1,1))

    def test_risk_context_and_guidance_without_verdict(self):
        case={"priority":"HIGH","kind":"dependency_observation","package":{"fixed_version":"2.0"},"evidence":[]}
        events=[{"tool":"catalog.kev","relation":False,"receipt_id":"a"*64,"records":[{"id":"CVE-2020-1234","source":"kev"}]},
                {"tool":"catalog.epss","relation":False,"receipt_id":"b"*64,"records":[{"id":"CVE-2020-1234","source":"epss","probability":0.5,"date":"2026-12-08"}]},
                {"tool":"catalog.advisories","relation":False,"receipt_id":"c"*64,"records":[{"id":"CVE-2020-1234","source":"nvd","cvss":[{"base_score":9.8,"version":"3.1","type":"Primary","source":"nvd"}]}]}]
        r=context(case,events)
        self.assertEqual(r["attention"],"known_exploitation_reference")
        self.assertEqual(r["cvss_refs"][0]["base_score"],9.8)
        self.assertEqual(r["cvss_refs"][0]["source"],"nvd")
        self.assertEqual(r["cvss_refs"][0]["metric_source"],"nvd")
        record=compact_record({"id":"CVE-2020-1234","source":"cve-list","cvss":[{"source":"CNA","version":"3.1","base_score":9.1}]})
        self.assertEqual(record["cvss"][0],{"source":"CNA","version":"3.1","base_score":9.1,"type":""})
        self.assertEqual(r["applicability"],"not_assessed")
        self.assertEqual(guidance(case,{"tool":None})["scanner_reported_fixed_version"],"2.0")


    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"),"JDK required")
    def test_product_sql_collection_witness_with_citations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"repo";init(root)
            raw=('class A { void f(String input) {\n'
                 'java.util.List<String> l=new java.util.ArrayList<>();\n'
                 'l.add(input);\n'
                 'String bar="safe"; bar=l.get(0);\n'
                 'db.executeQuery("select "+bar);\n'
                 '}}\n')
            rev=commit(root,{"A.java":raw})
            src=GitEvidence(root,rev)
            case={"id":"fixture","kind":"scanner_finding","file":"A.java","line":5,
                  "evidence":[{"tool":"semgrep","rule":"review-java-sql-concat"}]}
            r=inspect_case(src,case,source_anchor(src,case,set()))
            self.assertEqual(r["observations"],["sql_plus_expression","sql_local_may_dependency"])
            self.assertEqual({c["start"] for c in r["citations"]},{4,5})
            self.assertTrue(all(c["commit"]==rev for c in r["citations"]))
            self.assertNotIn("select",str(r))
