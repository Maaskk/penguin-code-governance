import hashlib
from pathlib import Path
import shutil
import tempfile
import unittest
from app.sql_evidence import inventory


@unittest.skipUnless(shutil.which('java') and shutil.which('javac'),'JDK required')
class SqlEvidenceTest(unittest.TestCase):
    def run_source(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            raw = ('class A { void f() {\n'+body+'\n}}\n').encode()
            (Path(tmp)/'A.java').write_bytes(raw)
            return inventory(tmp,[{'file':'A.java','sha256':hashlib.sha256(raw).hexdigest()}])

    def test_call_inventory_and_comments(self):
        rows=self.run_source('db.queryForObject(sql, T.class);\n// db.execute(sql);\ndb.prepareStatement(sql);\ndb.execute();')
        self.assertEqual([(r['kind'],r['detail']) for r in rows],[('framework_call','queryForObject'),('jdbc_call','prepareStatement')])

    def test_constants_and_unknown_barrier(self):
        rows=self.run_source('int n=86;\nif(7*42-n>200) x="a"; else x=y;\nint a=106;\nx=7*42-a>200?"a":y;\nint k=1;\nk=unknown();\nif(k>0) x=y;')
        self.assertEqual([r['detail'] for r in rows],['true','false'])

    def test_char_selector_and_java_integer_division(self):
        rows=self.run_source('String g="ABC";\nchar c=g.charAt(1);\nswitch(c){case \'B\': break;}\nint n=196;\nif(500/42+n>200) x=y;')
        self.assertEqual([(r['kind'],r['detail']) for r in rows],[('constant_char_selector','66'),('constant_condition','true')])

    def test_hash_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/'A.java').write_text('class A {}')
            with self.assertRaises(ValueError): inventory(tmp,[{'file':'A.java','sha256':'0'*64}])
