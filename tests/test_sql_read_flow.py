import hashlib
from pathlib import Path
import shutil
import tempfile
import unittest
from app.sql_read_flow import trace


@unittest.skipUnless(shutil.which('java') and shutil.which('javac'),'JDK required')
class ReadFlowTest(unittest.TestCase):
    def run_source(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            raw=('class A { void f(String input) {\nString bar="safe";\n'+body+'\n}}\n').encode()
            (Path(tmp)/'A.java').write_bytes(raw)
            return trace(tmp,[{'file':'A.java','sha256':hashlib.sha256(raw).hexdigest()}])

    def prefix(self):
        return 'java.util.List<String> l=new java.util.ArrayList<>();\nl.add(input);\nbar=l.get(0);\n'

    def test_concat_try_and_framework_call(self):
        rows=self.run_source(self.prefix()+'String q="select "+bar;\ntry { db.queryForObject(q, T.class); } catch(Exception e) {}')
        self.assertEqual([(r['origin'],r['method']) for r in rows],[('identifier_origin','queryForObject')])

    def test_overwrite_kills_dependency(self):
        self.assertEqual(self.run_source(self.prefix()+'bar="safe";\nString q="select "+bar;\ndb.execute(q);'),[])

    def test_branch_may_dependency(self):
        rows=self.run_source('if(input!=null){\n'+self.prefix()+'}\nString q="select "+bar;\ndb.execute(q);')
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['status'],'local_may_dependency')

    def test_unknown_transform_and_loop_barriers(self):
        self.assertEqual(self.run_source(self.prefix()+'bar=transform(bar);\ndb.execute(bar);'),[])
        self.assertEqual(self.run_source(self.prefix()+'while(input!=null){bar="safe";}\ndb.execute(bar);'),[])

    def test_bound_argument_not_sql_argument(self):
        self.assertEqual(self.run_source(self.prefix()+'db.queryForObject("select ?",bar);'),[])
