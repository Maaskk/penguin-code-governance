import unittest
from app.osv_diagnostics import diagnostic

C={"purl":"pkg:pypi/demo@1.0","version":"1.0"}

def advisory(**kw):
    return {"affected":[{"package":{"ecosystem":"PyPI","name":"demo"},**kw}]}

class OSVDiagnosticTest(unittest.TestCase):
    def test_invalid_explicit_version(self):
        self.assertEqual(diagnostic(C,advisory(versions=["invalid!"])), "explicit_version_unsupported")
    def test_bad_interval(self):
        self.assertEqual(diagnostic(C,advisory(ranges=[{"type":"ECOSYSTEM","events":[{"fixed":"2.0"}]}])),
                         "range_events_or_bounds_invalid")
    def test_invalid_versions_shape(self):
        self.assertEqual(diagnostic(C,advisory(versions="1.0")),"explicit_versions_shape")
    def test_purl_disagrees(self):
        self.assertEqual(diagnostic(C,{"affected":[{"package":{"name":"demo","ecosystem":"PyPI","purl":"pkg:pypi/other"}}]}),
                         "advisory_purl_disagrees")
    def test_versioned_advisory_purl(self):
        self.assertEqual(diagnostic(C,{"affected":[{"package":{"name":"demo","ecosystem":"PyPI","purl":"pkg:pypi/demo@1.0"}}]}),
                         "advisory_purl_invalid_or_unsupported")
    def test_valid_record_not_diagnosed(self):
        self.assertEqual(diagnostic(C,advisory(versions=["1.0"])),"not_malformed")


class IntervalDiagnosticTest(unittest.TestCase):
    def test_reversed_bounds(self):
        from app.osv_range_diagnostics import explain_interval
        self.assertEqual(explain_interval([{"introduced":"2.0"},{"fixed":"1.0"}],"1.0","pep440")["category"],
                         "reversed_or_empty_interval")

    def test_invalid_comparator_bound(self):
        from app.osv_range_diagnostics import explain_interval
        self.assertEqual(explain_interval([{"introduced":"0"},{"fixed":"invalid!"}],"1.0","pep440")["category"],
                         "comparator_rejected_bound")

    def test_disjoint_unordered_counterfactual(self):
        from app.osv_range_diagnostics import explain_interval
        events=[{"introduced":"3.0"},{"fixed":"4.0"},{"introduced":"1.0"},{"fixed":"2.0"}]
        self.assertEqual(explain_interval(events,"1.5","pep440"),
                         {"category":"overlap_or_order","reorder_candidate":True,"hypothetical_range_result":"match"})
        self.assertEqual(events[0],{"introduced":"3.0"})

    def test_overlap_not_repaired(self):
        from app.osv_range_diagnostics import explain_interval
        events=[{"introduced":"1.0"},{"fixed":"3.0"},{"introduced":"2.0"},{"fixed":"4.0"}]
        self.assertEqual(explain_interval(events,"2.0","pep440"),
                         {"category":"overlap_or_order","reorder_candidate":False,"hypothetical_range_result":None})

    def test_inclusive_boundary_not_repaired(self):
        from app.osv_range_diagnostics import explain_interval
        events=[{"introduced":"2.0"},{"fixed":"3.0"},{"introduced":"1.0"},{"last_affected":"2.0"}]
        self.assertFalse(explain_interval(events,"2.0","pep440")["reorder_candidate"])

    def test_diagnostic_keeps_original_category(self):
        value=advisory(ranges=[{"type":"ECOSYSTEM","events":[{"fixed":"2.0"}]}])
        self.assertEqual(diagnostic(C,value),"range_events_or_bounds_invalid")
        self.assertEqual(diagnostic(C,value,explain_ranges=True)["category"],"missing_introduction_or_zero_end")
