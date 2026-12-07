"""Run the workspace browser journey using only a fresh temporary database."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading

import uvicorn

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "app"), str(ROOT / "deploy")]
from accounts import provision
import store
from server import app
from review import compare


def main():
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as sock:
        store.DB = Path(tmp) / "browser.db"
        os.environ["PENGUIN_AUTH"] = "accounts"
        password = os.urandom(16).hex()
        source = ROOT / "docs/research/r0"
        original = json.loads((source / "report.json").read_text(encoding="utf-8"))
        coverage = {}
        tools, findings = compare(source, ["semgrep", "pmd"], coverage)
        data = dict(repo=original["repo"], commit=original["commit"], tools=tools,
                    title="Public development scan with intentionally absent base",
                    findings=findings, coverage=coverage)
        key = store.publish(data)
        for name, role in [("fixture-reviewer","reviewer"),("fixture-viewer","viewer")]:
            provision(name,role,password)
        provision("fixture-empty","viewer",password,[])
        sock.bind(("127.0.0.1",0))
        sock.listen()
        server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
        thread = threading.Thread(target=server.run, kwargs={"sockets":[sock]},daemon=True)
        thread.start()
        try:
            for suite in ["browser_workspace.cjs", "browser_severity.cjs"]:
                subprocess.run(["node",str(ROOT / "tests" / suite)],check=True,timeout=100,
                    env=dict(os.environ, REVIEW_TEST_URL=f"http://127.0.0.1:{sock.getsockname()[1]}/workspace?run={key}",
                             FIXTURE_PASSWORD=password))
        finally:
            server.should_exit = True
            thread.join(5)


if __name__ == "__main__":
    main()

