"""An offline MCP host adapter; acquires a real SDK stdio session per context."""
import asyncio
import json
import os
import sys
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[2]
ALLOWED = {"list_review_cases": {"offset", "limit"},
           "inspect_case_evidence": {"case_id", "expected_digest"},
           "compare_scanner_levels": {"case_id", "expected_digest"}}


@asynccontextmanager
async def connect():
    # SDK 1.30.0 adds only its documented platform environment allowlist.
    params = StdioServerParameters(command=sys.executable, args=["-E", "-s", "-m", "app.course_mcp.server"],
                                   cwd=ROOT, env={})
    with open(os.devnull, "w") as err:
        async with stdio_client(params, errlog=err) as (reader, writer):
            async with ClientSession(reader, writer, read_timeout_seconds=timedelta(seconds=20)) as session:
                await session.initialize()
                yield session


async def call(session, name, args, timeout=10):
    if name not in ALLOWED or not isinstance(args, dict) or not set(args) <= ALLOWED[name]:
        raise ValueError("invalid_call")
    if len(json.dumps(args, allow_nan=False).encode()) > 1024:
        raise ValueError("oversize_arguments")
    with anyio.fail_after(timeout):
        result = await session.call_tool(name, args)
    if result.isError:
        raise ValueError("tool_rejected")
    return json.loads(result.content[0].text)


async def demo():
    async with connect() as s:
        tools = await s.list_tools()
        page = await call(s, "list_review_cases", {})
        args = {"case_id": page["case_ids"][0], "expected_digest": page["receipt_digest"]}
        row = await call(s, "inspect_case_evidence", args)
        levels = await call(s, "compare_scanner_levels", args)
        await s.read_resource("appsec://audit/summary")
        await s.read_resource("appsec://audit/cases/" + args["case_id"])
        await s.get_prompt("review_asvs", {"case_id": args["case_id"]})
        return {"tools": [t.name for t in tools.tools], "page": page, "case": row, "comparison": levels}


if __name__ == "__main__":
    print(json.dumps(asyncio.run(demo()), indent=2))
