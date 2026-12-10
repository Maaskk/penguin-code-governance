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
