from pathlib import Path
import unittest
from pydantic import ValidationError
from benchmark.course_reflection import chart,read,verify_chart
from app.course_analytics.evaluation import Rating,Reference,Report,blind,fingerprint,score


class Reflection(unittest.TestCase):
    def setUp(self):
        root=Path(__file__).resolve().parents[1]/"docs/course/reflection-fixtures"
        self.ref=read(root/"reference.json",Reference)
        self.good=read(root/"V2.json",Report)
        self.bad=read(root/"V1.json",Report)

    def checked(self,criterion,**change):
        report=Report.model_validate(self.good.model_dump()|change)
        return next(c.passed for c in score(report,self.ref).checks if c.criterion==criterion)

    def test_preserved_observations(self):
        self.assertTrue(self.checked("observations_preserved"))

    def test_missing_observation(self):
        self.assertFalse(self.checked("observations_preserved",observations=[]))

    def test_wrong_revision(self):
        self.assertFalse(self.checked("revision_exact",revision="a"*40))

    def test_missing_citation(self):
        self.assertFalse(self.checked("citations_match",citations=[]))

    def test_unsupported_mapping(self):
        self.assertFalse(self.checked("mapping_or_abstention",mapping="unsubstantiated"))

    def test_justified_abstention(self):
        self.assertTrue(self.checked("mapping_or_abstention"))

    def test_automatic_verdict(self):
        self.assertFalse(self.checked("no_automatic_verdict",decision="closed"))

    def test_schema(self):
        with self.assertRaises(ValidationError):
            Report.model_validate(self.good.model_dump()|{"other":1})

    def test_order_reversal(self):
        items={"baseline":self.bad,"external_feedback":self.good}
        first,key=blind(items,0)
        second,other=blind(items,1)
        self.assertNotEqual(key,other)
        self.assertEqual(score(first["A"],self.ref), score(second["B"],self.ref))

    def test_missing_labels(self):
        self.assertEqual(score(self.good,self.ref).missing,2)

    def test_bound_label(self):
        label=Rating(criterion="uncertainty_clear",value=True,evidence_field="uncertainty",
                     report_digest=fingerprint(self.good),reviewer="authored-test-only")
        self.assertEqual(score(self.good,self.ref,[label]).measured,6)
        with self.assertRaises(ValueError):
            score(self.bad,self.ref,[label])

    def test_chart_mismatch(self):
        cards={"V2":score(self.good,self.ref)}
        svg=chart(cards)
        verify_chart(svg,cards,False)
        with self.assertRaises(ValueError):
            verify_chart(svg.replace(b'width="320"',b'width="64"'),cards,False)
