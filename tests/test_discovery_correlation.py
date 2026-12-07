import unittest
from copy import deepcopy
from app.discovery_correlation import associate


class AssociationTest(unittest.TestCase):
    def setUp(self):
        commit = 'a'*40
        ref = 'b'*64
        digest = 'c'*64
        cite = dict(id=ref, commit=commit, path='A.java', start=1, end=5, sha256=digest)
        self.scan = dict(commit=commit, mode='archived_scanner_replay', fresh_scanner_runs=0,
                         observations=1, evidence_ready=1, results=[dict(tool='semgrep', rule='weak-java-digest',
                         source_path='A.java', line=3, source_ref='d'*64+'#/runs/0/results/0',
                         location_index=0, status='evidence_ready', citation_id='e'*64)])
        self.followup = dict(commit=commit, mode='deterministic_configuration_followup', review_required=True,
                             model_attempts=0, fresh_analyzer_runs=1, analyzer_status='completed', artifact_sha256='f'*64,
                             discovery=dict(commit=commit, coverage='explicit_java_scope_only', discovered=True,
                             scope=[dict(path='A.java', sha256=digest)], citations=[cite], candidates=[
                             dict(path='A.java', line=3, status='weak_literal', evidence_status='git_bound', citation_id=ref),
                             dict(path='A.java', line=4, status='unresolved', evidence_status='git_bound', citation_id=ref)]),
                             investigations=[dict(path='A.java', line=4, status='unresolved', discovery_citation_id=ref)])

    def run_links(self):
        return associate(self.scan, self.followup)

    def test_shared_and_unmatched_retained(self):
        result = self.run_links()
        self.assertEqual(result['relationship_counts'], {'candidate_shared_location': 1, 'no_recorded_scanner_observation': 1})
        self.assertEqual(len(result['scanner_observations']), 1)
        self.assertEqual(len(result['discovery_candidates']), 2)
        self.assertTrue(result['review_required'])

    def test_same_engine_and_same_line_ambiguity(self):
        row = deepcopy(self.scan['results'][0])
        row['location_index'] = 1
        self.scan['results'].append(row)
        self.scan.update(observations=2, evidence_ready=2)
        self.assertEqual(self.run_links()['links'][0]['relationship'], 'ambiguous_location')
        self.scan['results'].pop()
        self.scan.update(observations=1, evidence_ready=1)
        self.followup['discovery']['candidates'].append(deepcopy(self.followup['discovery']['candidates'][0]))
        self.assertEqual(self.run_links()['links'][0]['relationship'], 'ambiguous_location')

    def test_scope_and_citation_mismatch(self):
        self.followup['commit'] = '0'*40
        with self.assertRaises(ValueError): self.run_links()
        self.followup['commit'] = self.scan['commit']
        self.followup['discovery']['citations'][0]['sha256'] = '0'*64
        with self.assertRaises(ValueError): self.run_links()

    def test_duplicate_raw_identity_rejected(self):
        self.scan['results'].append(deepcopy(self.scan['results'][0]))
        self.scan.update(observations=2, evidence_ready=2)
        with self.assertRaises(ValueError): self.run_links()

    def test_supported_claim_requires_bound_evidence(self):
        row = self.followup['investigations'][0]
        c = self.followup['discovery']['citations'][0]
        config = dict(id='1'*64, commit=self.scan['commit'], path='resources/hash.properties', sha256='2'*64)
        row.update(status='configuration_claims_supported', binding=dict(source='A.java', sink_line=4,
                   artifact_sha256='f'*64, analyzer_classification='weak_digest_candidate', resource=config['path'],
                   resource_sha256=config['sha256']), evidence={'source':c, 'configuration':config},
                   resource_claim=dict(status='supported', citation_ids=[config['id']], resource_classification='weak_digest_candidate'),
                   flow_claim=dict(status='supported', citation_ids=[c['id'],config['id']]))
        self.assertEqual(self.run_links()['configuration_investigations'][0]['status'], 'configuration_claims_supported')
        row['flow_claim']['citation_ids'] = ['0'*64]
        with self.assertRaises(ValueError): self.run_links()

    def test_missing_followup_and_unavailable_discovery(self):
        self.followup['investigations'].clear()
        with self.assertRaises(ValueError): self.run_links()
        self.followup['investigations'].append(dict(path='A.java',line=4,status='unresolved',discovery_citation_id='b'*64))
        self.followup['discovery']['candidates'][0].update(evidence_status='not_collected', citation_id=None)
        self.assertEqual(self.run_links()['links'][0]['relationship'], 'evidence_incomplete')
