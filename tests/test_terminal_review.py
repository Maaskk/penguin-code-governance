import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

from benchmark.terminal_review import decision_input,record


class TerminalReviewTest(unittest.TestCase):
    def test_decision_file_is_private_and_exact(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"decision.json"
            payload={"case":"a"*24,"expected_version":0,"status":"deferred",
                     "priority":"warning","reason":"Manual fixture only"}
            p.write_text(json.dumps(payload))
            p.chmod(0o600)
            self.assertEqual(decision_input(p),payload)
            p.write_text(json.dumps(dict(payload,unexpected=True)))
            with self.assertRaises(ValueError):
                decision_input(p)
            p.write_text(json.dumps(payload))
            p.chmod(0o644)
            with self.assertRaises(ValueError):
                decision_input(p)

    def test_no_write_without_explicit_consent(self):
        with patch("benchmark.terminal_review.snapshot") as audit:
            with self.assertRaises(ValueError):
                record(None,None,None,None,None,None,None,{},"user","password")
            audit.assert_not_called()
