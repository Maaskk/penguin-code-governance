import unittest
from pathlib import Path
from app.codeql_review_import import normalize_rows,diagnostics,combined_report,summarize

def row(tool,rule,level,line):
    return {"tool":tool,"rule":rule,"severity":level,"file":"src/Test.java","line":line,
            "message":"example","state":"Snapshot","source_ref":tool+"#1","location_index":0}

class CodeQLReviewImportTest(unittest.TestCase):
    def test_normalization(self):
        rows=[dict(row("codeql","java/xss","error",9),file="file:///tmp/pilot/source/src/Test.java"),
              dict(row("codeql","java/xss","error",9),file="../src/Test.java")]
        result,excluded=normalize_rows(rows,Path("/tmp/pilot/source"),{"src/Test.java"})
        self.assertEqual(len(result),1)
        self.assertEqual(result[0]["file"],"src/Test.java")
        self.assertEqual(excluded,1)

    def test_incomplete_coverage_remains_visible(self):
        original={"repo":"public","commit":"fixture","tools":{"semgrep":"complete","pmd":"complete"},
                  "findings":[row("semgrep","weak-java-digest","error",5),row("pmd","WeakDigestLiteral","warning",5)]}
        report=combined_report(original,[row("codeql","java/xss","error",5)],{"issues":["scanner_diagnostic"]},[])
        result=summarize(report)
        self.assertEqual(result["observations"],3)
        self.assertEqual(result["review_groups"],2)
        self.assertEqual(result["severity_disagreement_groups"],1)
        self.assertEqual(report["tools"]["codeql"],"incomplete")
        self.assertEqual(result["human_review_groups"],2)
        self.assertEqual(len(report["trace"][2]["review_queue"]),2)
        self.assertEqual(result["automatic_decisions"],0)
        self.assertFalse(next(g for g in report["reviews"] if g["family"]=="codeql/java/xss")["asvs_topic"])

    def test_diagnostics_preserved(self):
        doc={"runs":[{"tool":{"driver":{"name":"CodeQL"}},"invocations":[
            {"toolExecutionNotifications":[{"level":"warning","message":{"text":"fixture warning"}},
                                           {"level":"note","message":{"text":"note"}}]}]}]}
        out=diagnostics(doc)
        self.assertEqual(len(out),1)
        self.assertEqual(out[0]["message"],"fixture warning")
        doc["runs"][0]["tool"]["driver"]["name"]="other"
        with self.assertRaises(ValueError):
            diagnostics(doc)
