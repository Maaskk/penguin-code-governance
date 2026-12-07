from pathlib import Path
import shutil
import tempfile
import unittest

from app.fresh_config import _analyze, _match_rows, _path


class FreshConfigTest(unittest.TestCase):
    def test_exact_unique_locations(self):
        candidates = [{'path': 'src/A.java', 'line': 9}, {'path': 'src/B.java', 'line': 9}]
        a = b'src/A.java\t9\t7\t8\tr/hash.properties\tdigest\tkey\tweak_digest_candidate\n'
        b = a.replace(b'src/A.java', b'src/B.java')
        self.assertEqual(_match_rows(candidates, a + b), {('src/A.java', 9): 0, ('src/B.java', 9): 1})
        self.assertEqual(_match_rows(candidates, a + a + b), {('src/B.java', 9): 2})
        self.assertEqual(_match_rows(candidates + [candidates[0]], a), {})
        self.assertEqual(_match_rows(candidates, a.replace(b'\t9\t', b'\t10\t')), {})

    def test_invalid_paths_and_rows(self):
        for path in ('../A.java', '/A.java', 'a//A.java', 'a/./A.java'):
            with self.assertRaises(ValueError):
                _path(path)
        with self.assertRaises(ValueError):
            _match_rows([], b'bad\t0')

    @unittest.skipUnless(shutil.which('java') and shutil.which('javac'), 'JDK required')
    def test_fresh_real_analyzer_and_parse_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'resources').mkdir()
            (root / 'resources/hash.properties').write_text('algorithm=MD5\n')
            source = root / 'A.java'
            source.write_text('''import java.util.Properties;
import java.security.MessageDigest;
class A { void run() throws Exception {
Properties p = new Properties();
p.load(getClass().getClassLoader().getResourceAsStream("hash.properties"));
String alg = p.getProperty("algorithm");
MessageDigest.getInstance(alg);
}}
''')
            raw = _analyze(root, 'resources', 1)
            self.assertIn(b'weak_digest_candidate', raw)
            self.assertEqual(_match_rows([{'path':'A.java','line':7}], raw), {('A.java', 7): 0})
            (root / 'resources/hash.properties').write_text('algorithm=SHA-256\n')
            self.assertIn(b'outside_weak_list', _analyze(root, 'resources', 1))
            source.write_text('class A { broken syntax')
            with self.assertRaises(ValueError):
                _analyze(root, 'resources', 1)
