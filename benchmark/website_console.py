"""Internal runner for a single, fixed classroom print-statement check."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time

TOOL = os.environ["LESSON_TOOL"]
assert TOOL in {"semgrep", "codeql"}


def evaluate(case):
    if case not in ("print", "control"):
        raise ValueError("Unknown lesson")
    source = Path("/examples") / case / "Example.java"
    start = time.monotonic()
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        output = tmp / "report.sarif"
        if TOOL == "semgrep":
            shutil.copyfile(source, tmp / "Example.java")
            subprocess.run(["semgrep", "scan", "--quiet", "--no-rewrite-rule-ids", "--disable-version-check", "--metrics=off",
                            "--config", "/policy/lesson.yml", "--sarif", "--output", str(output),
                            "Example.java"], cwd=tmp, check=True, timeout=70)
        else:
            shutil.copytree(Path("/compiled") / case, tmp / "db")
            subprocess.run(["/opt/codeql/codeql", "database", "analyze", "db", "/policy/Console.ql",
                            "--format=sarifv2.1.0", "--ram=650", "--threads=1", "--rerun",
                            "--output", str(output)], cwd=tmp, check=True, timeout=240)
        raw = output.read_bytes()
    run, = json.loads(raw)["runs"]
    if any(i.get("executionSuccessful") is False for i in run.get("invocations", [])):
        raise ValueError("Tool failure")
    checks = []
    for result in run["results"]:
        rule = result["ruleId"]
        definition, = [r for r in run["tool"]["driver"]["rules"] if r["id"] == rule]
        location = result["locations"][0]["physicalLocation"]
        if (location["artifactLocation"]["uri"] != "Example.java"
                or rule not in ("classroom-console", "java/penguin-classroom-console")):
            raise ValueError((rule,location["artifactLocation"]["uri"]))
        level = result.get("level", definition.get("defaultConfiguration", {}).get("level", "warning"))
        checks.append(dict(tool=TOOL, rule=rule, path="Example.java", line=location["region"]["startLine"],
                           message=result["message"]["text"], level=level,
                           levelSource="result" if "level" in result else "default",
                           reportSha256=hashlib.sha256(raw).hexdigest()))
    return dict(tool=TOOL, revision=hashlib.sha256(source.read_bytes()).hexdigest(),
                sha256=hashlib.sha256(raw).hexdigest(), items=checks,
                seconds=round(time.monotonic()-start, 2))


class Lesson(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path not in ("/print", "/control") or self.headers.get("Content-Length","0") != "0":
            return self.send_error(400)
        try:
            body = json.dumps(evaluate(self.path[1:])).encode()
        except Exception:
            import traceback
            traceback.print_exc()
            return self.send_error(503)
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8019), Lesson).serve_forever()
