import asyncio
from importlib.util import find_spec
import json
import unittest
from app.course_mcp.receipt import PUBLIC_FILE, project
from app.course_analytics.sandbox import reference


class Demo(unittest.TestCase):
    def mutate(self, edit):
        receipt=json.loads(PUBLIC_FILE.read_bytes())
        edit(receipt)
        with self.assertRaisesRegex(ValueError,"unadmitted"):
            project(receipt)

    def test_schema(self):
        self.mutate(lambda d:d.update(schema="foreign"))

    def test_unsafe_path(self):
        self.mutate(lambda d:d["rows"][0].update(file="../private.txt"))

    def test_missing_evidence(self):
        self.mutate(lambda d:d["rows"][0]["V1"].update(scanner_observations=[]))

    def test_feedback_hash(self):
        self.mutate(lambda d:d["rows"][0].update(feedback_sha256="a"*64))

    @unittest.skipUnless(find_spec("mcp"), "isolated MCP SDK required")
    def test_real_rows(self):
        from benchmark.course_demo import read_public
        rows,reviews=asyncio.run(read_public())
        self.assertEqual(reference(rows)["disagreements"],8)
        self.assertTrue(all(r["human_decision"] is None and r["review_required"] for r in reviews))
