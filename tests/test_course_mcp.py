import asyncio
from importlib.util import find_spec
import json
import os
import unittest
from unittest.mock import AsyncMock, patch

from app.course_mcp.receipt import PUBLIC_FILE, PUBLIC_DIGEST, load_cases, lookup, project

HAS_MCP = find_spec("mcp") is not None
if HAS_MCP:
    from mcp.client.stdio import get_default_environment
    from app.course_mcp.client import call, connect
    from benchmark.course_mcp_trace import trace


class Projection(unittest.TestCase):
    def test_admitted(self):
        self.assertEqual(len(load_cases()), 8)

    def test_restricted_mutation(self):
        doc = json.loads(PUBLIC_FILE.read_bytes())
        doc["rows"][0]["restricted"] = True
        with self.assertRaises(ValueError):
            project(doc)

    def test_wrong_digest(self):
        with self.assertRaisesRegex(ValueError, "receipt_mismatch"):
            lookup(load_cases(), next(iter(load_cases())), "0"*64)

    def test_unknown_id(self):
        with self.assertRaisesRegex(ValueError, "unknown_case"):
            lookup(load_cases(), "0"*24, PUBLIC_DIGEST)

    def test_minimal_fields(self):
        for row in load_cases().values():
            self.assertEqual(set(row), {"case_id","levels","priority","asvs","source_status","review_required"})

    @unittest.skipUnless(HAS_MCP, "isolated MCP SDK required")
    def test_environment(self):
        with patch.dict(os.environ, {"GITHUB_TOKEN":"test-only","GROQ_API_KEY":"test-only"}):
            self.assertFalse({"GITHUB_TOKEN","GROQ_API_KEY"} & get_default_environment().keys())


@unittest.skipUnless(HAS_MCP, "isolated MCP SDK required")
class Protocol(unittest.IsolatedAsyncioTestCase):
    async def test_discovery(self):
        async with connect() as s:
            ts = {t.name:t for t in (await s.list_tools()).tools}
            self.assertEqual(set(ts), {"inspect_case_evidence","compare_scanner_levels","list_review_cases"})
            self.assertEqual(ts["list_review_cases"].inputSchema["properties"]["limit"]["maximum"], 8)

    async def test_primitives_and_matching_ids(self):
        log = await trace()
        self.assertEqual(len(log["events"]), 11)
        self.assertTrue(all(e["request_id"]==e["response_id"] for e in log["events"]))

    async def test_tool_results(self):
        async with connect() as s:
            a = await call(s,"list_review_cases",{"offset":1,"limit":1})
            args = dict(case_id=a["case_ids"][0],expected_digest=PUBLIC_DIGEST)
            self.assertTrue((await call(s,"inspect_case_evidence",args))["review_required"])
            self.assertTrue((await call(s,"compare_scanner_levels",args))["disagreement"])

    async def test_bad_pagination(self):
        async with connect() as s:
            self.assertTrue((await s.call_tool("list_review_cases", {"limit":99})).isError)

    async def test_unknown_tool(self):
        async with connect() as s:
            self.assertTrue((await s.call_tool("run_shell", {})).isError)

    async def test_malformed_case(self):
        async with connect() as s:
            self.assertTrue((await s.call_tool("inspect_case_evidence", {"case_id":"../a"})).isError)

    async def test_direct_extra_argument(self):
        async with connect() as session:
            response = await session.call_tool("list_review_cases", {"path": "unexpected"})
            self.assertTrue(response.isError)

    async def test_child_credential_isolation(self):
        import sys
        from mcp.client.stdio import stdio_client, StdioServerParameters
        program = ("import os; print('{wrong' if 'COURSE_TEST_CREDENTIAL' in os.environ "
                   "else '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}',flush=True)")
        params=StdioServerParameters(command=sys.executable,args=["-E","-s","-c",program],env={})
        with patch.dict(os.environ, {"COURSE_TEST_CREDENTIAL":"synthetic-probe"}):
            async with stdio_client(params) as (reader,_):
                result=await asyncio.wait_for(reader.receive(),5)
                self.assertEqual(result.message.root.id,1)
                with self.assertRaises(Exception) as closed:
                    await asyncio.wait_for(reader.receive(),5)
                import anyio
                self.assertIsInstance(closed.exception,anyio.EndOfStream)

    async def test_argument_bound(self):
        with self.assertRaisesRegex(ValueError,"oversize"):
            await call(None, "list_review_cases", {"offset":"x"*2048})

    async def test_unknown_argument(self):
        with self.assertRaisesRegex(ValueError,"invalid_call"):
            await call(None, "list_review_cases", {"path":"private"})

    async def test_timeout(self):
        class Slow:
            async def call_tool(self,*args):
                await asyncio.sleep(5)
        with self.assertRaises(TimeoutError):
            await call(Slow(),"list_review_cases",{},timeout=0.01)

    async def test_closed_transport(self):
        transport=AsyncMock()
        transport.call_tool.side_effect=ConnectionError()
        with self.assertRaises(ConnectionError):
            await call(transport,"list_review_cases",{})
