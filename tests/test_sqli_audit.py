import tempfile
import unittest
from pathlib import Path
from app.sqli_audit import paired_audit, read_bound
from app.sqli_benchmark import RULES


class SQLAuditTest(unittest.TestCase):
    def fixture(self):
        labels = {f'BenchmarkTest{i:05d}.java': i <= 4 for i in range(1,9)}
        names = list(labels)
        doc = dict(errors=[], paths={'scanned':names}, results=[])
        for rule, indices in zip(RULES, ([0,1,4,5], [0,2,4,6])):
            for i in indices:
                doc['results'].append(dict(check_id=rule,path=names[i],start={'line':3},end={'line':4}))
        return doc, labels

    def test_paired_overlap_and_ensemble(self):
        doc, labels = self.fixture()
        report = paired_audit(doc, labels)
        self.assertEqual(report['agreement']['positive'], dict(both=1,sink_only=1,taint_only=1,neither=1))
        self.assertEqual(report['agreement']['negative'], report['agreement']['positive'])
        self.assertEqual(report['union']['tp'], 3)
        self.assertEqual(report['union']['fp'], 3)
        self.assertEqual(report['intersection']['tp'], 1)
        self.assertEqual(report['intersection']['fp'], 1)

    def test_duplicate_alerts_preserved(self):
        doc, labels = self.fixture()
        doc['results'].append(doc['results'][0].copy())
        report = paired_audit(doc, labels)
        self.assertEqual(len(report['files'][0]['alerts'][RULES[0]]), 2)
        self.assertEqual(report['scores'][RULES[0]]['tp'], 2)

    def test_bad_range_and_missing_coverage(self):
        doc, labels = self.fixture()
        doc['results'][0]['end']['line'] = 1
        with self.assertRaises(ValueError): paired_audit(doc, labels)
        doc, labels = self.fixture()
        doc['paths']['scanned'] = list(labels)[:-1]
        with self.assertRaises(ValueError): paired_audit(doc, labels)

    def test_bound_read_rejects_modified_bytes_and_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'a'
            path.write_bytes(b'abc')
            self.assertEqual(read_bound(path, 3), b'abc')
            with self.assertRaises(ValueError): read_bound(path, 2)
            with self.assertRaises(ValueError): read_bound(path, 3, '0'*64)
            link = path.with_name('link')
            link.symlink_to(path)
            with self.assertRaises(ValueError): read_bound(link, 3)
