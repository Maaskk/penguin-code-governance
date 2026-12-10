import unittest
from app.ecosystem import location,osv_projection,expected_policy,validate,compare_sides,relevant

class EcosystemTests(unittest.TestCase):
    def test_pinned_registry_only(self):
        config={"images":{"syft":"anchore/syft@sha256:"+"a"*64},"osv_cache":None}
        self.assertEqual(validate(config),config)
        for ref in ("anchore/syft:latest","bad/syft@sha256:"+"a"*64):
            with self.assertRaises(ValueError):
                validate(dict(config,images={"syft":ref}))

    def test_scope_and_path_binding(self):
        manifest={"requirements.txt":"x"}
        self.assertEqual(location("file:///src/requirements.txt",manifest),"requirements.txt")
        for value in ("/etc/passwd","file://host/src/requirements.txt","../requirements.txt"):
            with self.assertRaises(ValueError):
                location(value,manifest)
        self.assertTrue(relevant("zizmor",".github/workflows/ci.yml"))
        self.assertFalse(relevant("checkov",".github/workflows/ci.yml"))

    def test_osv_observation_and_aliases(self):
        doc={"results":[{"source":{"path":"/src/requirements.txt"},"packages":[
            {"package":{"name":"urllib3","version":"1.26.5","ecosystem":"PyPI"},
             "vulnerabilities":[{"id":"GHSA-abcd-abcd-abcd","aliases":["CVE-2023-1234"]}]}]}]}
        count,rows=osv_projection(doc,{"requirements.txt":"x"},"a"*64)
        self.assertEqual(count,1)
        self.assertEqual(rows[0]["aliases"],["CVE-2023-1234"])
        self.assertIn("#/results/0/packages/0/vulnerabilities/0",rows[0]["source_ref"])

    def test_policy_fail_closed(self):
        value={"scanner_statuses":{"semgrep":"incomplete"},"new_error_observations":1,"human_review_required":True}
        failures,warnings=expected_policy(value)
        self.assertEqual(len(failures),2);self.assertEqual(len(warnings),1)
        self.assertEqual(expected_policy(dict(value,scanner_statuses={"semgrep":"complete"},
                               new_error_observations=0,human_review_required=False)),([],[]))

    def test_comparison_preserves_baseline_unavailable(self):
        row={"rule":"x","file":"Dockerfile","fingerprint":{},"line":1,"message":"candidate"}
        prior={"sha256":None,"issues":["missing_artifact"],"results_read":0}
        now={"sha256":"a"*64,"issues":[],"results_read":1}
        rows,cov=compare_sides("checkov",([],prior,None),([row],now,0))
        self.assertEqual(rows[0]["state"],"Baseline unavailable")
        self.assertEqual(cov["base"],prior)
