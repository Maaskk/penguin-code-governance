import unittest

from app.agents import audit, markdown


class ConsolePairTest(unittest.TestCase):
    def test_disagreement_requires_both_matching_rules_at_one_location(self):
        semgrep = dict(tool="semgrep", rule="classroom-console", severity="note",
                       file="Example.java", line=1, state="Snapshot")
        codeql = dict(semgrep, tool="codeql", rule="java/penguin-classroom-console",
                      severity="warning")
        report = audit(dict(repo="lesson", commit="one", title="Style review",
                            tools={"semgrep": "complete", "codeql": "complete"},
                            findings=[semgrep, codeql]))
        case, = report["reviews"]
        self.assertEqual(case["priority"], "warning")
        self.assertTrue(case["needs_review"])
        self.assertIsNone(case["asvs_topic"])
        self.assertIn("Awaiting human review", markdown(report))
        for separate in (dict(codeql, line=2), dict(codeql, rule="java/unrelated")):
            report["findings"] = [semgrep, separate]
            self.assertEqual(len(audit(report)["reviews"]), 2)
