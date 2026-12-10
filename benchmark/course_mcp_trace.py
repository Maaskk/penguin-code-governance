"""Second independent stdio consumer. Record only correlated IDs and outcomes."""
import asyncio
import json
import os
import sys

from app.course_mcp.client import ROOT
from app.course_mcp.receipt import PUBLIC_DIGEST


async def trace():
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR") if k in os.environ}
    child = await asyncio.create_subprocess_exec(
        sys.executable, "-E", "-s", "-m", "app.course_mcp.server", cwd=ROOT, env=env,
        stdin=-1, stdout=-1, stderr=asyncio.subprocess.DEVNULL, limit=32768)
    records = []

    async def send(message):
        child.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
        await child.stdin.drain()

    async def request(method, params):
        identifier = len(records) + 1
        await send({"id": identifier, "method": method, "params": params})
        response = json.loads(await asyncio.wait_for(child.stdout.readline(), 10))
        if response.get("id") != identifier or "result" not in response:
            raise ValueError("invalid_protocol_reply")
        result = response["result"]
        if result.get("isError"):
            raise ValueError("tool_error")
        records.append({"method": method, "request_id": identifier, "response_id": response["id"],
                        "result_keys": sorted(result)})
        return result

    try:
        init = await request("initialize", {"protocolVersion": "2025-11-25",
                             "capabilities": {}, "clientInfo": {"name": "course-replay", "version": "1"}})
        await send({"method": "notifications/initialized"})
        await request("tools/list", {})
        page = await request("tools/call", {"name": "list_review_cases", "arguments": {"limit": 1}})
        case = json.loads(page["content"][0]["text"])["case_ids"][0]
        for name in ("inspect_case_evidence", "compare_scanner_levels"):
            await request("tools/call", {"name": name, "arguments": {"case_id": case, "expected_digest": PUBLIC_DIGEST}})
        await request("resources/list", {})
        await request("resources/templates/list", {})
        for uri in ("appsec://audit/summary", "appsec://audit/cases/" + case):
            await request("resources/read", {"uri": uri})
        await request("prompts/list", {})
        await request("prompts/get", {"name": "review_asvs", "arguments": {"case_id": case}})
        return {"protocol": init["protocolVersion"], "events": records}
    finally:
        child.stdin.close()
        try:
            await asyncio.wait_for(child.wait(), 5)
        except TimeoutError:
            child.kill()
            await child.wait()


if __name__ == "__main__":
    print(json.dumps(asyncio.run(trace()), indent=2))
