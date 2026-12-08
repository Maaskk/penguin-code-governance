"""Run the workspace browser journey using only a fresh temporary database."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import importlib.util

import uvicorn

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "app"), str(ROOT / "deploy")]
from accounts import provision
import store
from server import app
from review import compare
from publish_receipt import publish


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
            engine = os.getenv("REVIEW_TEST_ENGINE_MODULE")
            if engine:
                spec = importlib.util.spec_from_file_location("external_engine", engine)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                rows=[dict(row,source_path=row["file"],status="needs_review") for row in findings]
                scan=dict(commit=data["commit"],mode="archived_scanner_replay",fresh_scanner_runs=0,
                          observations=len(rows),evidence_ready=0,results=rows)
                investigation=dict(commit=data["commit"],status="needs_review",evidence={},
                                   binding=dict(source=rows[0]["source_path"],sink_line=rows[0]["line"]))
                def unavailable():
                    raise AssertionError("Missing source must not execute A3")
                result=module.coordinate(scan,investigation,unavailable)
                os.environ["REVIEW_ENGINE_PUBLISHERS"]="fixture-reviewer"
                base=f"http://127.0.0.1:{sock.getsockname()[1]}"
                payload=dict(schema_version=1,execution_id="archived-engine-browser",
                             expected_version=0,result=result)
                publish(base,key,"fixture-reviewer",password,payload)
                publish(base,key,"fixture-reviewer",password,payload)
                pipeline=dict(schema_version=1,id=123,attempt=1,commit=data["commit"],
                              repo=data["repo"],
                              status="completed",conclusion="failure",expected_version=0)
                publish(base,key,"fixture-reviewer",password,pipeline,"pipelines")
            suites = ["browser_workspace.cjs", "browser_severity.cjs"]
            if os.environ.get("REVIEW_TEST_REACT") == "1":
                suites.append("browser_react.cjs")
            for suite in suites:
                if suite == "browser_react.cjs":
                    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
                    source_repo = "fixture/verified-source"
                    source_key = store.publish(dict(repo=source_repo, commit=revision, tools={"fixture":"complete"},
                        title="Authored source citation fixture", findings=[dict(tool="fixture", rule="fixture",
                        file="README.md", line=1, message="Authored exact-source browser fixture",
                        severity="note", state="New")]))
                    os.environ["REVIEW_SOURCE_CHECKOUTS"] = json.dumps({source_repo:str(ROOT)})
                    os.environ["VERIFIED_FIXTURE_RUN"] = source_key
                subprocess.run(["node",str(ROOT / "tests" / suite)],check=True,timeout=100,
                    env=dict(os.environ, REVIEW_TEST_URL=f"http://127.0.0.1:{sock.getsockname()[1]}/workspace?run={key}",
                             FIXTURE_PASSWORD=password))
        finally:
            server.should_exit = True
            thread.join(5)


if __name__ == "__main__":
    main()

