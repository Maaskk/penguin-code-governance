import unittest
from unittest.mock import patch
from benchmark.fresh_agent_matrix import compare_versions,measure

def report(name,version):
    return {"findings":[],"dependency_inventory":{"components":[{"name":name,"version":version}],
           "vulnerabilities":[],"artifacts":{"sbom":{"status":"captured"}}}}

class FreshAgentMatrixTest(unittest.TestCase):
    def test_version_change_not_fix(self):
        value=compare_versions("jinja-version-change",{"introduced":report("jinja2","2.10.1"),
                                                        "corrected":report("Jinja2","3.1.5")})
        self.assertTrue(value["authored_change"])
        self.assertTrue(value["expected_versions_observed"])
        self.assertEqual(value["fix_verdict"],"not_assessed")

    def test_persistent_version(self):
        value=compare_versions("requests-persistent",{"introduced":report("requests","2.19.1"),
                                                       "corrected":report("requests","2.19.1")})
        self.assertFalse(value["authored_change"])
        self.assertTrue(value["expected_versions_observed"])

    def test_missing_component_is_coverage_gap(self):
        value=compare_versions("requests-persistent",{"introduced":report("requests","2.19.1"),
                                                       "corrected":report("other","2.19.1")})
        self.assertFalse(value["expected_versions_observed"])

    def test_zero_cases_are_not_proof_of_safety(self):
        body={"cases":[],"total_cases":0,"deferred_cases":0}
        with patch("benchmark.fresh_agent_matrix.validate",return_value=(body,{})):
            value=measure(report("requests","2.19.1"),{})
        self.assertEqual(value["verified_range_evidence_cases"],0)
        self.assertTrue(value["review_required"])

    def test_distinguish_native_and_source_counts(self):
        doc=report("requests","2.19.1")
        doc["dependency_inventory"]["vulnerabilities"]=[{},{}]
        body={"total_cases":2,"deferred_cases":1,"cases":[{"dependency_intelligence":{
            "status":"verified_assessment","aggregate":"affected_range_match","reason_counts":{"supported_osv_evidence":2},
            "catalog_records":3,"selection":{"source_status_counts":{"affected_range_match":2,"unknown":1}}}}]}
        with patch("benchmark.fresh_agent_matrix.validate",return_value=(body,{})):
            value=measure(doc,{})
        self.assertEqual(value["scanner_native_dependency_observations"],2)
        self.assertEqual(value["verified_range_evidence_cases"],1)
        self.assertEqual(value["source_evaluation_counts"]["affected_range_match"],2)
        self.assertEqual(value["unselected_dependency_cases"],1)
