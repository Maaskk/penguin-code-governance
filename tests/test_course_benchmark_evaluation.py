import unittest
from benchmark.course_benchmark_evaluation import score,labels_for

class CourseBenchmarkEvaluationTest(unittest.TestCase):
    def test_balanced_partial_detection(self):
        labels={str(i):i<12 for i in range(24)}
        self.assertEqual(score(labels,{str(i) for i in range(6)}),
                         {"tp":6,"fp":0,"fn":6,"tn":12,"precision":1.0,
                          "recall":0.5,"f1":2/3,"accuracy":0.75})

    def test_out_of_scope_prediction(self):
        with self.assertRaises(ValueError):
            score({"a":True},{"b"})

    def test_category_and_duplicate_labels(self):
        names=[f"BenchmarkTest{i:05}" for i in range(24)]
        rows=[f"{n},hash,{'true' if i<12 else 'false'},328" for i,n in enumerate(names)]
        raw="\n".join(rows).encode()
        self.assertEqual(sum(labels_for(raw,names).values()),12)
        with self.assertRaises(ValueError):
            labels_for(raw+b"\n"+rows[0].encode(),names)
        with self.assertRaises(ValueError):
            labels_for(raw.replace(b"hash",b"xss",1),names)
