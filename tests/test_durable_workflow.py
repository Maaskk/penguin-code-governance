import sqlite3
import tempfile
import unittest
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

from app.durable_workflow import advance, review_locations, STAGES


class DurableWorkflowTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / 'workflow.sqlite'
        self.contract = {'commit': 'a'*40, 'mode': 'fixture'}
        self.calls = []

    def execute(self, stage, inputs):
        self.calls.append(stage)
        self.assertEqual(list(inputs), sorted(STAGES[:STAGES.index(stage)]))
        return {'stage': stage}

    def test_resume_and_final_replay(self):
        for i in range(4):
            state = advance(self.db, self.contract, self.execute)
            self.assertEqual(state['completed'], list(STAGES[:i+1]))
        self.assertEqual(state['status'], 'review_ready')
        self.assertTrue(state['review_required'])
        self.assertEqual(advance(self.db, self.contract, self.execute), state)
        self.assertEqual(self.calls, list(STAGES))

    def test_contract_and_storage_integrity(self):
        advance(self.db, self.contract, self.execute)
        with self.assertRaisesRegex(ValueError, 'contract'):
            advance(self.db, {'commit': 'b'*40}, self.execute)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute('UPDATE stages SET body=? WHERE position=0', (b'{}',))
        with self.assertRaisesRegex(ValueError, 'digest'):
            advance(self.db, self.contract, self.execute)
        self.assertEqual(self.calls, ['scan'])

    def test_failure_no_retry(self):
        def fail(*args):
            raise RuntimeError('fixture')
        self.assertEqual(advance(self.db, self.contract, fail)['status'], 'failed')
        self.assertEqual(advance(self.db, self.contract, self.execute)['status'], 'failed')
        self.assertEqual(self.calls, [])

    def test_interrupted_reservation_no_retry(self):
        def interrupt(*args):
            raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            advance(self.db, self.contract, interrupt)
        self.assertEqual(advance(self.db, self.contract, self.execute)['status'], 'in_flight')
        self.assertEqual(self.calls, [])

    def test_concurrent_worker_cannot_repeat_stage(self):
        entered, release = Event(), Event()
        def wait(stage, inputs):
            entered.set()
            if not release.wait(5):
                raise RuntimeError('fixture timeout')
            return self.execute(stage, inputs)
        with ThreadPoolExecutor(2) as pool:
            first = pool.submit(advance, self.db, self.contract, wait)
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual(advance(self.db, self.contract, self.execute)['status'], 'in_flight')
            finally:
                release.set()
            self.assertEqual(first.result()['status'], 'paused')
        self.assertEqual(self.calls, ['scan'])

    def test_review_questions_not_compliance(self):
        result = review_locations(dict(commit='a'*40, discovery_candidates=[{'citation_id':'b'*64}],
            configuration_investigations=[], scanner_observations=[], links=[dict(path='A.java', line=1,
            relationship='ambiguous_location', scanner_indices=[], discovery_indices=[0], configuration_indices=[])]))
        self.assertEqual(result['status'], 'insufficient_evidence')
        self.assertEqual(result['items'][0]['citation_ids'], ['b'*64])
        self.assertIn('same digest invocation', result['items'][0]['question'])
        self.assertTrue(result['review_required'])
