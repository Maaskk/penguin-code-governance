"""Verify two bounded tools with the approved public classroom inputs."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import http.client
import json
from pathlib import Path
import subprocess

from app.course_analytics import sandbox
from app.course_mcp.receipt import PUBLIC_DIGEST, load_cases

ORIGIN = "https://appsec-185-2-100-205.sslip.io"
HOST = "appsec-185-2-100-205.sslip.io"
LOGIN = "/workspace/app/login"
ZAP = "ghcr.io/zaproxy/zaproxy@sha256:5ca82326d46caeb263d64ace43af453219ba1c86375017d079b315680e24e2d7"
PYTHON = "docker.io/library/python@sha256:6e13e65c55e33adf203d77ee371cf8bf5d81bd4902ef07565721f46bf44917af"


def capture_login():
    started = datetime.now(timezone.utc)
    conn = http.client.HTTPSConnection(HOST, timeout=15)
    try:
        conn.request("GET", LOGIN, headers={"User-Agent": "Penguin public response verification"})
        response = conn.getresponse()
        body = response.read(128 * 1024 + 1)
        if response.status != 200 or len(body) > 128 * 1024:
            raise ValueError("Unexpected public response")
        headers = [{"name": key, "value": value} for key, value in response.getheaders()
                   if key.lower() not in {"set-cookie", "authorization", "set-cookie2"}]
        mimetype = response.getheader("Content-Type", "")
        if not mimetype.startswith("text/html"):
            raise ValueError("Expected the public login document")
        return {"log": {"version": "1.2", "creator": {"name": "Penguin public capture", "version": "1"},
                        "entries": [{
                            "startedDateTime": started.isoformat(), "time": 0,
                            "request": {"method": "GET", "url": ORIGIN + LOGIN, "httpVersion": "HTTP/1.1",
                                        "cookies": [], "headers": [{"name": "Host", "value": HOST}],
                                        "queryString": [], "headersSize": -1, "bodySize": 0},
                            "response": {"status": 200, "statusText": response.reason, "httpVersion": "HTTP/1.1",
                                         "cookies": [], "headers": headers, "redirectURL": "",
                                         "content": {"size": len(body), "mimeType": mimetype,
                                                     "text": body.decode("utf-8")},
                                         "headersSize": -1, "bodySize": len(body)},
                            "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0}
                        }]}}
    finally:
        conn.close()


def passive_zap(work, output):
    inputs = work / "input"
    inputs.mkdir()
    har = inputs / "login.har"
    har.write_text(json.dumps(capture_login()))
    plan = {
        "env": {"contexts": [{"name": "Public sign-in", "urls": [ORIGIN + LOGIN]}]},
        "jobs": [
            {"type": "import", "parameters": {"type": "har", "fileName": "/input/login.har",
                                                "sendRequests": False, "maxMessages": 1}},
            {"type": "passiveScan-wait", "parameters": {"maxDuration": 1}},
            {"type": "report", "parameters": {"template": "traditional-json", "reportDir": "/reports",
                                               "reportFile": "passive", "reportTitle": "Public sign-in response"}},
        ],
    }
    (inputs / "plan.json").write_text(json.dumps(plan))
    inputs.chmod(0o755)
    for path in inputs.iterdir():
        path.chmod(0o444)
    reports = work / "reports"
    reports.mkdir()
    reports.chmod(0o777)
    subprocess.run([
        "docker", "run", "--rm", "--pull=never", "--network=none", "--cpus=1", "--memory=1g",
        "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128",
        "-v", f"{inputs}:/input:ro", "-v", f"{reports}:/reports:rw", ZAP, "zap.sh", "-cmd",
        "-autorun", "/input/plan.json",
    ], check=True, timeout=150)
    raw = (reports / "passive.json").read_bytes()
    report = json.loads(raw)
    sites = report["site"]
    if len(sites) != 1 or sites[0]["@name"] != ORIGIN:
        raise ValueError("Report does not identify the approved response")
    alerts = sites[0]["alerts"]
    return {"scope": "one public sign-in response", "observations": len(alerts),
            "severity_counts": dict(Counter(str(item["riskcode"]) for item in alerts)),
            "archive_sha256": hashlib.sha256(har.read_bytes()).hexdigest(),
            "report_sha256": hashlib.sha256(raw).hexdigest(), "scanner_requests_sent": 0,
            "container_image": ZAP, "version": report["@version"]}


def code_action():
    image = subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}", PYTHON],
                                    text=True, timeout=8).strip()
    cases = load_cases()
    rows = [{"case": f"c{idx:03d}", "scanner_count": len(item["levels"]),
             "disagreement": len(set(item["levels"].values())) > 1,
             "evidence": "unknown", "asvs": "unknown"}
            for idx, item in enumerate(cases.values(), 1)]
    # The disposable operator runner approves one different OCI digest.
    # No browser request or expression can supply the image.
    sandbox.IMAGE = image
    totals = sandbox.run(rows, sandbox.EXPRESSION)
    if totals["disagreements"] != 8:
        raise ValueError("Unexpected public course totals")
    return {"rows": len(rows), "totals": totals, "loaded_course_sha256": PUBLIC_DIGEST,
            "container_image": PYTHON, "image_id": image, "execution": "offline Docker guest",
            "model_calls": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", choices=("zap", "code-action"))
    parser.add_argument("work", type=Path)
    args = parser.parse_args()
    args.work.mkdir()
    out = args.work / "evidence"
    out.mkdir(mode=0o700)
    result = passive_zap(args.work, out) if args.tool == "zap" else code_action()
    (out / "receipt.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
