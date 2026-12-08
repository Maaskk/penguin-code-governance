import json
import unittest
from unittest.mock import patch,Mock
from app.delegation_provider import body_for,choose
from app.hosted_budget import GROQ_MODEL
from app.sql_selection import canonical
from app.task_delegation import TOOLS

class DelegationProviderTest(unittest.TestCase):
    def view(self):
        return {"schema":"appsec.delegation-view.v1","goal":"evidence_gap","budget":1,
                "candidates":[{"id":f"t{i*2+j+1}","case":f"c{i+1}","tool":tool,
                  "scanner":"neither","collection_origin":"identifier_origin"}
                  for i in range(4) for j,tool in enumerate(TOOLS)]}
    def test_maximum_payload(self):
        body=body_for(self.view(),GROQ_MODEL)
        self.assertLessEqual(len(canonical(body)),2048)
        self.assertEqual(body["max_completion_tokens"],50)
        self.assertNotIn("BenchmarkTest",str(body))
        self.assertEqual(len(json.loads(body["messages"][1]["content"])["rows"]),8)
    def test_reject_unknown_field(self):
        v=self.view()
        v["candidates"][0]["path"]="secret"
        with self.assertRaises(ValueError):
            body_for(v,GROQ_MODEL)
    def test_reject_duplicate_task(self):
        v=self.view()
        v["candidates"][1]["tool"]=v["candidates"][0]["tool"]
        with self.assertRaises(ValueError):
            body_for(v,GROQ_MODEL)
