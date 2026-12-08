import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from contextlib import closing
from unittest.mock import patch
from app.hosted_budget import BudgetError, reservation


class BudgetTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'ledger.sqlite'
        env = patch.dict(os.environ, {'APPSEC_HOSTED_LEDGER': str(self.path), 'APPSEC_HOSTED_OPT_IN': 'yes', 'APPSEC_HOSTED_MAX_REQUESTS': '2'}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.model = 'test/model:free'
        self.body = {'model': self.model, 'max_tokens': 50}

    def call(self):
        with reservation(self.model, self.body) as usage:
            usage.update(prompt_tokens=100, completion_tokens=10)

    def test_limit_and_contract(self):
        self.call()
        with patch.dict(os.environ, {'APPSEC_HOSTED_MAX_REQUESTS': '3'}):
            with self.assertRaisesRegex(BudgetError, 'contract'): self.call()
        self.call()
        with self.assertRaisesRegex(BudgetError, 'exhausted'): self.call()
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute('SELECT status,prompt_tokens,completion_tokens FROM requests').fetchall(), [('completed',100,10)]*2)

    def test_concurrent_or_uncertain_reservation_blocks(self):
        with self.assertRaises(KeyboardInterrupt):
            with reservation(self.model, self.body):
                with self.assertRaisesRegex(BudgetError, 'uncertain'): self.call()
                raise KeyboardInterrupt()
        with self.assertRaisesRegex(BudgetError, 'uncertain'): self.call()

    def test_failure_blocks(self):
        with self.assertRaises(RuntimeError):
            with reservation(self.model, self.body): raise RuntimeError('fixture')
        with self.assertRaisesRegex(BudgetError, 'uncertain'): self.call()

    def test_unreported_usage_blocks(self):
        with self.assertRaisesRegex(BudgetError, 'usage_unverified'):
            with reservation(self.model, self.body): pass
        with self.assertRaisesRegex(BudgetError, 'uncertain'): self.call()

    def test_requires_opt_in_and_valid_body(self):
        with patch.dict(os.environ, {'APPSEC_HOSTED_OPT_IN': 'no'}):
            with self.assertRaises(BudgetError): self.call()
        with self.assertRaises(BudgetError):
            with reservation(self.model, dict(self.body, max_tokens=500)): pass
        self.assertFalse(self.path.exists())
