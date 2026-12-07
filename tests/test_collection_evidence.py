import hashlib
from pathlib import Path
import shutil
import tempfile
import unittest
from app.collection_evidence import inventory


@unittest.skipUnless(shutil.which('java') and shutil.which('javac'), 'JDK required')
class CollectionEvidenceTest(unittest.TestCase):
    def run_source(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            raw = ('class A { void f(String input) {\n'+body+'\n}}\n').encode()
            (Path(tmp)/'A.java').write_bytes(raw)
            return inventory(tmp,[{'file':'A.java','sha256':hashlib.sha256(raw).hexdigest()}])

    def test_index_shift(self):
        rows = self.run_source('java.util.List<String> l=new java.util.ArrayList<>();\nl.add("a");\nl.add(input);\nl.add("b");\nl.remove(0);\nString x=l.get(0);\nString y=l.get(1);')
        self.assertEqual([(r['kind'],r['origin_line']) for r in rows], [('identifier_origin',4),('literal_origin',5)])

    def test_map_overwrite(self):
        rows = self.run_source('java.util.Map<String,String> m=new java.util.HashMap<>();\nm.put("k",input);\nString x=m.get("k");\nm.put("k","constant");\nx=m.get("k");')
        self.assertEqual([(r['kind'],r['origin_line']) for r in rows], [('identifier_origin',3),('literal_origin',5)])

    def test_unknown_mutation_and_alias(self):
        for barrier in ('unknown(l);','java.util.List<String> alias=l;','l.clear();','if(input!=null) l.remove(0);'):
            with self.subTest(barrier=barrier):
                rows=self.run_source('java.util.List<String> l=new java.util.ArrayList<>();\nl.add("a");\n'+barrier+'\nString x=l.get(0);')
                self.assertEqual([r['kind'] for r in rows],['unresolved'])

    def test_unknown_index_and_method_value(self):
        for body in ('l.add("a");\nString x=l.get(index);','l.add(transform(input));\nString x=l.get(0);'):
            rows=self.run_source('java.util.List<String> l=new java.util.ArrayList<>();\n'+body)
            self.assertEqual([r['kind'] for r in rows],['unresolved'])

    def test_unrelated_get_and_bad_hash(self):
        self.assertEqual(self.run_source('other.get(0);'), [])
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/'A.java').write_text('class A {}')
            with self.assertRaises(ValueError): inventory(tmp,[{'file':'A.java','sha256':'0'*64}])
