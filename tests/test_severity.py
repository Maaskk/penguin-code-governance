import json
import unittest
from pathlib import Path
from app.sarif_levels import resolve
from app.review import load_sarif
from app.agents import audit

class SeverityTest(unittest.TestCase):
    def setUp(self):
        self.run = {"tool":{"driver":{"rules":[{"id":"D","defaultConfiguration":{"level":"error"}}]}},
                    "invocations":[{"ruleConfigurationOverrides":[{"descriptor":{"index":0},"configuration":{"level":"note"}}]}]}

    def level(self, **extra):
        fields=resolve(self.run, {"ruleId":"D", **extra})[1]
        return fields["raw_severity"],fields["severity"],fields["severity_source"]

    def test_precedence(self):
        self.assertEqual(self.level(level="warning"), ("warning","warning","result"))
        self.assertEqual(self.level(), (None,"note","invocation_override"))
        self.run["invocations"].append({})
        self.assertEqual(self.level(provenance={"invocationIndex":0}), (None,"note","invocation_override"))
        self.assertEqual(self.level(), (None,"error","rule_default"))
        self.assertEqual(self.level(provenance={"invocationIndex":1}), (None,"error","rule_default"))
        self.assertEqual(self.level(ruleId="unknown"), (None,"warning","sarif_default"))
        self.assertEqual(self.level(kind="pass"), (None,"none","result_kind"))
        with self.assertRaises(TypeError): self.level(kind="pass",level="error")

    def test_extension_override_is_scoped_to_component(self):
        self.run["tool"]["extensions"]=[{"name":"extra","rules":[{"id":"D","defaultConfiguration":{"level":"warning"}}]}]
        self.assertEqual(self.level(rule={"index":0,"toolComponent":{"index":0}}), (None,"warning","rule_default"))
        self.run["invocations"][0]["ruleConfigurationOverrides"][0]["configuration"]={"enabled":True}
        self.assertEqual(self.level(), (None,"error","rule_default"))

    def test_original_reports_conflict(self):
        rows=[]
        for tool in ("pmd","semgrep"):
            for row in load_sarif(Path(f"docs/research/r0/head-{tool}.sarif")):
                if row["rule"].endswith(("weak-java-digest","WeakDigestLiteral")):
                    rows.append(dict(row,tool=tool,state="Snapshot"))
        self.assertEqual(len(rows),16)
        self.assertTrue(all(r["raw_severity"] is None for r in rows))
        report=audit(dict(repo="OWASP",commit="pinned",tools={},findings=rows))
        self.assertEqual(len(report["reviews"]),8)
        for f in report["reviews"]:
            self.assertTrue(f["needs_review"])
            self.assertEqual(f["priority"],"error")
            self.assertEqual({e["severity"] for e in f["evidence"]},{"warning","error"})
