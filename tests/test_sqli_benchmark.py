import unittest
from app.sqli_benchmark import select_cohort, score_baseline, RULES


class SQLBaselineTest(unittest.TestCase):
    def test_balanced_order_independent_selection(self):
        rows = [f'BenchmarkTest{i:05d},sqli,{str(i%2==0).lower()},89' for i in range(12)]
        a = select_cohort('\n'.join(rows).encode(), 3)
        b = select_cohort('\n'.join(reversed(rows)).encode(), 3)
        self.assertEqual(a, b)
        self.assertEqual((len(a), sum(a.values())), (6, 3))

    def test_invalid_label_inputs(self):
        for raw in (b'BenchmarkTest00001,sqli,true,22', b'BenchmarkTest00001,sqli,unknown,89',
                    b'BenchmarkTest00001,sqli,true,89\nBenchmarkTest00001,sqli,true,89'):
            with self.assertRaises(ValueError):
                select_cohort(raw, 1)

    def fixture(self):
        labels = {'BenchmarkTest00001.java': True, 'BenchmarkTest00002.java': False}
        doc = {'errors': [], 'paths': {'scanned': ['/src/'+n for n in labels]}, 'results': [
            {'check_id': RULES[0], 'path': n} for n in labels] + [
            {'check_id': 'policy.'+RULES[1], 'path': '/src/BenchmarkTest00001.java'}]*2}
        return doc, labels

    def test_file_level_scoring(self):
        doc, labels = self.fixture()
        results = score_baseline(doc, labels)
        self.assertEqual(results[RULES[0]]['fp'], 1)
        self.assertEqual(results[RULES[1]]['f1'], 1)
        self.assertEqual(results[RULES[1]]['raw_alerts'], 2)
        self.assertEqual(results[RULES[1]]['flagged_files'], 1)

    def test_incomplete_coverage_and_errors(self):
        doc, labels = self.fixture()
        doc['paths']['scanned'].pop()
        with self.assertRaisesRegex(ValueError, 'coverage'):
            score_baseline(doc, labels)
        doc, labels = self.fixture()
        doc['errors'] = [{'message': 'parse failure'}]
        with self.assertRaisesRegex(ValueError, 'Incomplete'):
            score_baseline(doc, labels)

    def test_unknown_result_rejected(self):
        doc, labels = self.fixture()
        doc['results'][0]['check_id'] = 'other'
        with self.assertRaisesRegex(ValueError, 'Unexpected'):
            score_baseline(doc, labels)
