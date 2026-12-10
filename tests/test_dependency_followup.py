import unittest

from app.dependency_followup import compare_observation


def item(case,ident=("pkg:maven/example/demo@1","CVE-2020-1234"),version="1",target="pom.xml"):
    return {"case":case,"identity":ident,"version":version,"target":target}


def indexed(*rows,captured=True):
    by={}
    for row in rows:
        if row["identity"]:
            by.setdefault(row["identity"],[]).append(row)
    return {r["case"]:r for r in rows},by,captured


class DependencyFollowupTest(unittest.TestCase):
    def test_same_version_and_target(self):
        a,b=item("a"),item("b")
        result=compare_observation("a",indexed(a),indexed(b))
        self.assertEqual(result["status"],"same_reported_version_reobserved")
        self.assertEqual(result["matching_cases"],["b"])
        self.assertEqual(result["target_comparison"],"same_reported_target")

    def test_different_reported_version_not_remediation(self):
        a,b=item("a"),item("b",version="2",target="other.xml")
        result=compare_observation("a",indexed(a),indexed(b))
        self.assertEqual(result["status"],"different_reported_version_reobserved")
        self.assertEqual(result["target_comparison"],"different_reported_target")

    def test_different_purl_not_inferred_identity(self):
        a,b=item("a"),item("b",ident=("pkg:maven/example/demo@2","CVE-2020-1234"))
        self.assertEqual(compare_observation("a",indexed(a),indexed(b))["status"],
                         "not_reobserved_exact_identity")

    def test_missing_or_incomplete_capture(self):
        a=item("a")
        self.assertEqual(compare_observation("a",indexed(a),indexed())["status"],"not_reobserved_exact_identity")
        self.assertEqual(compare_observation("a",indexed(a),indexed(captured=False))["status"],"identity_or_capture_unresolved")
        self.assertEqual(compare_observation("a",indexed(item("a",ident=None)),indexed(a))["status"],"identity_or_capture_unresolved")

    def test_ambiguous_identity(self):
        a,b,c=item("a"),item("b"),item("c")
        self.assertEqual(compare_observation("a",indexed(a),indexed(b,c))["status"],"ambiguous_exact_identity")
        self.assertEqual(compare_observation("a",indexed(a,c),indexed(b))["status"],"ambiguous_exact_identity")

    def test_other_advisory_not_equated(self):
        a,b=item("a"),item("b",ident=("pkg:maven/example/demo@1","CVE-2020-1235"))
        self.assertEqual(compare_observation("a",indexed(a),indexed(b))["status"],"not_reobserved_exact_identity")
