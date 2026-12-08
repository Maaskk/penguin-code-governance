"""Preview archived scanner evidence and an existing hosted receipt, locally.

Fresh disposable database, loopback only, named scoped login, no model calls.
"""
import argparse
import getpass
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time

import httpx
import uvicorn
from starlette.responses import PlainTextResponse

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "app"), str(ROOT / "deploy")]
from accounts import provision
from hosted_receipt_schema import verify_hosted
from publish_receipt import publish
from review import compare
from server import app
import store


@app.middleware("http")
async def preview_no_inference(request, call_next):
    if request.url.path.endswith("/assist"):
        return PlainTextResponse("Inference is disabled in this local preview.", status_code=503)
    return await call_next(request)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--checkout", type=Path)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    if args.receipt.stat().st_size > 17000:
        parser.error("Receipt too large")
    envelope = json.loads(args.receipt.read_text(encoding="utf-8"))
    payload = verify_hosted(envelope)
    archive = ROOT / "docs/research/r0"
    original = json.loads((archive / "report.json").read_text(encoding="utf-8"))
    if (payload["repository"], payload["commit"]) != (original["repo"], original["commit"]):
        parser.error("Receipt does not match the archived public benchmark report")
    coverage = {}
    tools, findings = compare(archive, ["semgrep", "pmd"], coverage)
    data = dict(repo=original["repo"], commit=original["commit"], tools=tools,
                title="Public benchmark preview (archived scan, incomplete base)",
                findings=findings, coverage=coverage)
    password = os.urandom(24).hex() if args.check_only else getpass.getpass("Choose a temporary preview password (14+ characters): ")
    if not 14 <= len(password) <= 256:
        parser.error("Password must be 14–256 characters")
    username = "preview-reviewer"
    with tempfile.TemporaryDirectory(prefix="appsec-preview-") as tmp, socket.socket() as sock:
        store.DB = Path(tmp) / "preview.sqlite"
        os.environ["PENGUIN_AUTH"] = "accounts"
        os.environ["REVIEW_ENGINE_PUBLISHERS"] = username
        os.environ["REVIEW_SOURCE_CHECKOUTS"] = json.dumps(
            {data["repo"]: str(args.checkout.resolve(strict=True))} if args.checkout else {})
        key = store.publish(data)
        provision(username, "reviewer", password, [data["repo"]])
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        base = "http://127.0.0.1:" + str(sock.getsockname()[1])
        server = uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started:
                if not thread.is_alive() or time.monotonic() >= deadline:
                    raise RuntimeError("Local preview server failed to start")
                time.sleep(0.05)
            first = publish(base, key, username, password, envelope, "hosted-claims")
            second = publish(base, key, username, password, envelope, "hosted-claims")
            if first != second or first != {"digest": envelope["sha256"]}:
                raise RuntimeError("Receipt publication mismatch")
            with httpx.Client(auth=(username, password), timeout=10, trust_env=False) as client:
                response = client.get(base + "/api/workspace/" + key + "/hosted-claims")
                response.raise_for_status()
                records = response.json()
                if len(records) != 1 or records[0]["receipt"] != envelope:
                    raise RuntimeError("Receipt readback mismatch")
                html = client.get(base + "/workspace")
                html.raise_for_status()
                if "/hosted-claims?limit=50" not in html.text:
                    raise RuntimeError("Hosted Studio view missing")
            print(json.dumps({"status": "published_and_read_back", "repository": data["repo"],
                              "commit": data["commit"], "archived_observations": len(findings),
                              "hosted_receipts": 1, "selected_action": payload["selected_action"],
                              "tool_executions": payload["tool_executions"], "usage": payload["usage"],
                              "receipt_sha256": envelope["sha256"], "new_inference_requests": 0}, indent=2), flush=True)
            if not args.check_only:
                print("\nOpen: " + base + "/workspace?run=" + key + "#studio", flush=True)
                print("Username: " + username + "\nUse the temporary password you just entered.", flush=True)
                print("Open Agent Studio. Press Ctrl+C here to stop the preview.", flush=True)
                while thread.is_alive():
                    thread.join(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            server.should_exit = True
            thread.join(10)
            if thread.is_alive():
                raise RuntimeError("Preview server did not stop")


if __name__ == "__main__":
    main()
