import unittest
from copy import deepcopy
import hashlib

from app.workspace_handoff import build_handoff, verify_handoff, canonical


class WorkspaceHandoffTest(unittest.TestCase):
    def setUp(self):
        self.repo, self.commit, self.run = "team/repo", "a"*40, "run-1"
        ref = "b"*64
        row = dict(tool="semgrep", source_ref="c"*64+"#/runs/0/results/0", location_index=0,
                   source_path="src/A.java", line=4, rule="weak-java-digest", severity="error",
                   status="evidence_ready", citation_id=ref, message="untrusted source text")
        self.result = dict(commit=self.commit, mode="deterministic_four_role_control", review_required=True,
                           model_attempts=0, fresh_scanner_runs=0,
                           A1=dict(mode="archive_ingestion", observations=1, evidence_ready=1, coverage="archived_digest_observations_only"),
                           A2=dict(groups=[dict(relationship="single_observation", severity_conflict=False, observations=[row])]),
                           A3=dict(mode="deterministic", finding_status="needs_review", result=dict(commit=self.commit,
                                   mode="deterministic", model_attempts=0, review_required=True, status="in_flight",
                                   decision_steps=1, claims={}, events=[dict(event="decision_reserved",step=1)])),
                           A4=dict(requirement="v5.0.0-11.4.1",status="insufficient_evidence",review_required=True,citation_ids=[ref]))

    def make(self):
        return build_handoff(self.repo,self.run,self.result)

    def verify(self, envelope):
        return verify_handoff(envelope,self.repo,self.commit,self.run)

    def test_review_only_and_stable(self):
        envelope = self.make()
        payload = self.verify(envelope)
        self.assertEqual(envelope,self.make())
        self.assertNotIn("untrusted source text",str(payload))
        self.assertEqual(payload["A3"]["result"]["status"],"in_flight")
        self.assertTrue(payload["review_required"])

    def test_scope_and_digest(self):
        envelope = self.make()
        for repo,commit,run in [("other/repo",self.commit,self.run),(self.repo,"b"*40,self.run),(self.repo,self.commit,"different")]:
            with self.assertRaises(ValueError):
                verify_handoff(envelope,repo,commit,run)
        envelope["payload"]["A1"]["observations"]=2
        with self.assertRaises(ValueError):
            self.verify(envelope)

    def test_recomputed_digest_does_not_admit_extra_authority(self):
        envelope = self.make()
        envelope["payload"]["release_approved"]=True
        envelope["sha256"]=hashlib.sha256(canonical(envelope["payload"])).hexdigest()
        with self.assertRaises(ValueError):
            self.verify(envelope)

    def test_reject_fabricated_claim_support(self):
        self.result["A3"]["finding_status"]="configuration_claims_supported"
        with self.assertRaises(ValueError):
            self.make()

    def test_reject_missing_observation_and_forged_reference(self):
        original=deepcopy(self.result)
        self.result["A1"]["observations"]=2
        with self.assertRaises(ValueError):
            self.make()
        self.result=original
        self.result["A3"]["result"]["claims"]["verify_flow"]={"status":"supported","citation_ids":["d"*64]}
        with self.assertRaises(ValueError):
            self.make()

    def test_no_hosted_or_compliance_claims(self):
        self.result["model_attempts"]=1
        with self.assertRaises(ValueError):
            self.make()
        self.result["model_attempts"]=0
        self.result["A4"]["status"]="compliant"
        with self.assertRaises(ValueError):
            self.make()
