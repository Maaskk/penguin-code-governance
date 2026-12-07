import hashlib
from pathlib import Path
import shutil
import tempfile
import unittest

from app.discovery_agent import run_discovery


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK required")
class DiscoveryAgentTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def source(self, expressions):
        raw = ('import java.security.MessageDigest;\nclass A { void check(String alg) throws Exception {\n'
               + ''.join('MessageDigest.getInstance(' + a + ');\n' for a in expressions) + '}}\n').encode()
        (self.root / 'A.java').write_bytes(raw)
        return [{'file': 'A.java', 'sha256': hashlib.sha256(raw).hexdigest()}]

    def test_real_tools_adaptive_feedback(self):
        views = []
        def choose(view):
            views.append(view)
            if 'discover' in view['allowed']:
                return 'discover'
            if 'collect_unresolved' in view['allowed']:
                return 'collect_unresolved'
            return 'stop'
        result = run_discovery(self.root, self.source(['"MD2"', 'alg', '"SHA-256"']), mode='scripted_fixture', choose=choose)
        self.assertEqual(views[1]['counts'], {'weak_literal': 1, 'unresolved': 1, 'outside_weak_list': 1})
        self.assertEqual(result['evidence_counts'], {'not_collected': 1, 'source_bound': 1})
        self.assertEqual(result['citations'][0]['sha256'], self.source(['"MD2"', 'alg', '"SHA-256"'])[0]['sha256'])
        self.assertEqual(result['status'], 'needs_review')
        self.assertEqual(result['model_attempts'], 0)

    def test_budget_preserves_unexamined(self):
        result = run_discovery(self.root, self.source(['"MD2"', '"MD5"', 'alg']), citation_budget=1)
        self.assertEqual(result['evidence_counts'], {'source_bound': 1, 'not_collected': 2})
        self.assertEqual(len(result['citations']), 1)

    def test_no_candidate_does_not_mean_clean(self):
        result = run_discovery(self.root, self.source(['"SHA-256"']))
        self.assertTrue(result['discovered'])
        self.assertEqual(result['candidates'], [])
        self.assertEqual(result['status'], 'needs_review')
        self.assertEqual(result['events'][-1]['event'], 'review_requested')

    def test_invalid_choice_and_tampered_scope(self):
        manifest = self.source(['"MD5"'])
        result = run_discovery(self.root, manifest, mode='scripted_fixture', choose=lambda _: '../secret')
        self.assertFalse(result['discovered'])
        self.assertEqual(result['events'], [{'step': 1, 'event': 'decision_invalid'}])
        (self.root / 'A.java').write_text('changed')
        with self.assertRaisesRegex(ValueError, 'digest'):
            run_discovery(self.root, manifest)

    def test_parse_failure_never_clean(self):
        raw = b'class A { broken syntax'
        (self.root / 'A.java').write_bytes(raw)
        result = run_discovery(self.root, [{'file':'A.java','sha256':hashlib.sha256(raw).hexdigest()}])
        self.assertFalse(result['discovered'])
        self.assertEqual(result['events'][-1]['event'], 'tool_failed')
        self.assertTrue(result['review_required'])
