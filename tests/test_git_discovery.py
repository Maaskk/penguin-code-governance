import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from app.git_discovery import discover_revision
from app.source_evidence import GitEvidence, EvidenceError


@unittest.skipUnless(shutil.which('git') and shutil.which('javac') and shutil.which('java'), 'Git and JDK required')
class GitDiscoveryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git('init', '-q')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('config', 'user.name', 'Fixture')
        for path, expression in [('one/Utils.java', '"MD2"'), ('two/Utils.java', 'alg'), ('Other.java', '"MD5"')]:
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text('import java.security.MessageDigest;\nclass Utils { void run(String alg) throws Exception {\nMessageDigest.getInstance(' + expression + ');\n}}\n')
        (self.root / 'Link.java').symlink_to('Other.java')
        self.git('add', '.')
        self.git('commit', '-qm', 'fixture')
        self.commit = self.git('rev-parse', 'HEAD').strip()

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args], text=True, stderr=subprocess.DEVNULL)

    def test_distinct_paths_and_immutable_source(self):
        (self.root / 'one/Utils.java').write_text('changed working tree')
        result = discover_revision(self.root, self.commit, ['two/Utils.java', 'one/Utils.java'])
        self.assertEqual(result['counts'], {'weak_literal': 1, 'unresolved': 1})
        self.assertEqual(result['evidence_counts'], {'git_bound': 2})
        self.assertEqual({r['path'] for r in result['candidates']}, {'one/Utils.java', 'two/Utils.java'})
        self.assertTrue(all(GitEvidence(self.root, self.commit).verify(c) for c in result['citations']))
        self.assertTrue(result['review_required'])

    def test_invalid_scope(self):
        for paths in ([], ['Other.java', 'Other.java'], ['../Other.java'], ['Link.java'], ['Missing.java']):
            with self.subTest(paths=paths), self.assertRaises(ValueError):
                discover_revision(self.root, self.commit, paths)

    def test_revisions_and_budget(self):
        paths = ['one/Utils.java', 'Other.java']
        before = discover_revision(self.root, self.commit, paths, citation_budget=1)
        self.assertEqual(before['evidence_counts'], {'git_bound': 1, 'not_collected': 1})
        (self.root / 'Other.java').write_text('class Other {}\n')
        self.git('add', 'Other.java')
        self.git('commit', '-qm', 'second revision')
        after = discover_revision(self.root, self.git('rev-parse', 'HEAD').strip(), paths)
        self.assertNotEqual(before['scope_sha256'], after['scope_sha256'])
        self.assertEqual(after['counts'], {'weak_literal': 1})
