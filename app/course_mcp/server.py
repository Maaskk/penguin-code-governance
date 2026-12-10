"""Local MCP process. Only fixed public metadata crosses its stdio boundary."""
import json
import sys
from typing import Annotated

import anyio
from mcp.server.fastmcp import FastMCP
from mcp.server.stdio import stdio_server
from pydantic import Field

from .receipt import CASE_PATTERN, PUBLIC_DIGEST, load_cases, lookup

server = FastMCP("Public SAST evidence")
cases = load_cases()
CaseId = Annotated[str, Field(pattern=CASE_PATTERN, max_length=24)]
ReceiptDigest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$", max_length=64)]


@server.tool()
def list_review_cases(offset: Annotated[int, Field(ge=0, le=8)] = 0,
                      limit: Annotated[int, Field(ge=1, le=8)] = 4) -> dict:
    """List a bounded page of public case identifiers and the pinned receipt digest."""
    return {"case_ids": sorted(cases)[offset:offset + limit], "total": len(cases),
            "receipt_digest": PUBLIC_DIGEST}


@server.tool()
def inspect_case_evidence(case_id: CaseId, expected_digest: ReceiptDigest) -> dict:
    """Read admitted metadata for one case at the expected receipt revision."""
    return lookup(cases, case_id, expected_digest)


@server.tool()
def compare_scanner_levels(case_id: CaseId, expected_digest: ReceiptDigest) -> dict:
    """Compare original scanner levels while preserving the baseline priority."""
    row = lookup(cases, case_id, expected_digest)
    return {"levels": row["levels"], "disagreement": len(set(row["levels"].values())) > 1,
            "priority": row["priority"]}


@server.resource("appsec://audit/summary")
def summary() -> str:
    return json.dumps({"cases": len(cases), "receipt_digest": PUBLIC_DIGEST})


@server.resource("appsec://audit/cases/{case_id}")
def case_resource(case_id: str) -> str:
    return json.dumps(lookup(cases, case_id, PUBLIC_DIGEST))


@server.prompt()
def review_asvs(case_id: CaseId) -> str:
    """Prepare a human-selected ASVS review question for one admitted case."""
    lookup(cases, case_id, PUBLIC_DIGEST)
    return f"Review case {case_id}. Cite the observations and explain the unresolved ASVS applicability."


# FastMCP 1.x normally coerces arguments. Enforce the advertised schema also
# for clients that connect directly and bypass our host adapter.
for tool in server._tool_manager.list_tools():
    tool.parameters["additionalProperties"] = False
server._mcp_server.call_tool(validate_input=True)(server.call_tool)


class Frames:
    """Bound the physical JSON-RPC line before the SDK parses untrusted JSON."""
    def __aiter__(self):
        return self

    async def __anext__(self):
        line = await anyio.to_thread.run_sync(sys.stdin.buffer.readline, 8193, abandon_on_cancel=True)
        if not line or len(line) > 8192:
            raise StopAsyncIteration
        return line.decode("utf-8")


async def main():
    async with stdio_server(stdin=Frames()) as (reader, writer):
        protocol = server._mcp_server
        await protocol.run(reader, writer, protocol.create_initialization_options())


if __name__ == "__main__":
    anyio.run(main)
