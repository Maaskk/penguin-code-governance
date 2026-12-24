"""Classroom review with authored evidence or fresh fixed Java style checks."""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory, mkdtemp

from fastapi.testclient import TestClient

from app.operational_scan import environment

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "deploy"), str(ROOT / "app")]
from accounts import provision
from deploy.audit_worker import drain
from server import app

FIXTURES = {
    "java": ("Example.java", "class Example { String label = \"classroom fixture\"; }\n",
             (("semgrep", "weak-java-digest"), ("pmd", "WeakDigestLiteral"))),
    "python": ("example.py", "label = \"classroom fixture\"\n",
               (("semgrep", "review-md5"), ("bandit", "B324"))),
}


def run(root, fixture, decision):
    import store
    original = store.DB
    repo = "synthetic/guided-" + fixture
    live = fixture == "console"
    if live:
        from benchmark.classroom_console import SOURCE, scan
        path, authored_source = "Example.java", SOURCE
    else:
        path, authored_source, tools = FIXTURES[fixture]
    checkout = root / "fixture"
    checkout.mkdir(mode=0o700)
    (checkout / path).write_text(authored_source, encoding="utf-8")
    def git(*args):
        return subprocess.check_output(["git", "-c", "core.hooksPath=/dev/null",
                                        "-c", "commit.gpgsign=false", "-C", str(checkout), *args],
                                       env=environment(), text=True, timeout=10).strip()
    git("init", "-q")
    git("add", "--", path)
    git("-c", "user.name=Classroom Demo", "-c", "user.email=demo@example.invalid", "commit", "-qm", "Fixture")
    revision = git("rev-parse", "HEAD")
    settings = {"PENGUIN_AUTH": "accounts", "PENGUIN_OFFLINE": "yes", "APPSEC_HOSTED_OPT_IN": "no",
                "REVIEW_SOURCE_CHECKOUTS": json.dumps({repo: str(checkout)})}
    previous = {name: os.environ.get(name) for name in settings}
    try:
        store.DB = root / "demo.sqlite"
        os.environ.update(settings)
        if live:
            print("Running Semgrep and PMD on the generated Java example…", flush=True)
            findings = scan(root)
            if git("show", "HEAD:" + path) != authored_source.strip():
                raise ValueError("Fixture mismatch")
        else:
            findings = [
                {"file": path, "line": 1, "tool": tool, "rule": rule, "severity": level,
                 "message": "Authored evidence for reviewer walkthrough", "state": "New",
                 "source_ref": "authored-"+tool}
                for (tool, rule), level in zip(tools, ("warning", "error"))
            ]
        run_id = store.publish({
            "repo": repo, "commit": revision,
            "title": "Java console output" if live else "Authored classroom observations",
            "tools": {r["tool"]: "complete" if live else "incomplete" for r in findings},
            "findings": findings,
        })
        password = secrets.token_urlsafe(24)
        for name, role, scope in (("reviewer", "reviewer", repo), ("viewer", "viewer", repo),
                                  ("other", "reviewer", "synthetic/other")):
            provision(name, role, password, [scope])
        reviewer, viewer = ("reviewer", password), ("viewer", password)
        with TestClient(app, base_url="http://localhost") as client:
            jobs = f"/api/workspace/{run_id}/audit-jobs"
            job = client.post(jobs, auth=reviewer, json={"profile": "admitted_evidence"}).raise_for_status().json()
            drain(root / "worker")
            url = jobs + "/" + job["id"]
            state = client.get(url, auth=viewer).raise_for_status().json()
            if state["status"] != "review_ready" or state["cursor"] != 4:
                raise ValueError("Demo worker did not finish")
            trace = client.get(url + "/trace", auth=viewer).raise_for_status().json()
            report = client.get("/api/report", params={"run": state["report_id"]},
                                auth=viewer).raise_for_status().json()
            if len(report["reviews"]) != 1 or len(report["reviews"][0]["evidence"]) != 2:
                raise ValueError("Prepared observations did not correlate")
            case = report["reviews"][0]
            inbox = client.get(f"/api/workspace/{run_id}", auth=viewer).raise_for_status().json()
            if inbox["can_review"] is not False:
                raise ValueError("Viewer received reviewer access")
            citation = client.get(f"/api/workspace/{run_id}/{case['id']}/source/0",
                                  auth=viewer).raise_for_status().json()
            print("Prepared repository", repo)
            for stage in state["completed"]:
                print(stage, trace[stage]["agent"])
            for observation in case["evidence"]:
                print(observation["tool"], observation["severity"], observation["file"])
            print("Pinned fixture citation", citation["id"])
            print("Worker evidence status", trace["investigate"]["assessments"][0]["source_status"])
            for mapped in trace["report"]["mapped"]:
                item=mapped["assessment"]
                print("ASVS",item["id"],item["status"])
                print("Reviewer question",item["question"])
            print("Human review required", trace["report"]["review_required"])
            if decision is None and sys.stdin.isatty():
                decision = input("Record a demo decision (confirmed / dismissed / deferred / Enter to skip): ").strip()
            if decision:
                if decision not in ("confirmed", "dismissed", "deferred"):
                    raise ValueError("Unknown reviewer decision")
                endpoint = f"/api/runs/{run_id}/findings/{case['id']}/decision"
                note = {"expected_version": 0, "status": decision, "priority": "warning",
                        "reason": "Authored classroom decision."}
                if client.post(endpoint, auth=viewer, json=note).status_code != 403:
                    raise ValueError("Viewer could write")
                client.post(endpoint, auth=reviewer, json=note).raise_for_status()
                if client.post(endpoint, auth=reviewer, json=note).status_code != 409:
                    raise ValueError("Stale edit accepted")
            if client.get(url, auth=("other", password)).status_code != 404:
                raise ValueError("Unrelated repository could see the trace")
            history = client.get(f"/api/runs/{run_id}/history", auth=reviewer).raise_for_status().json()
            for event in history:
                print("Review history",event["kind"],event["value"]["status"],event["value"]["reviewer"])
            if decision and (len(history) != 1 or history[0]["value"]["status"] != decision):
                raise ValueError("The recorded decision did not match the reviewer input")
            return {"profile": "admitted_evidence", "repository": repo, "commit": revision,
                    "stages": state["completed"], "case_id": case["id"], "citation": citation["id"],
                    "priority": case["priority"], "decision": decision,
                    "evidence": [{"tool": row["tool"], "severity": row["severity"],
                                  "file": row["file"], "line": row["line"]} for row in case["evidence"]],
                    "asvs": [{"id": row["assessment"]["id"], "status": row["assessment"]["status"]}
                             for row in trace["report"]["mapped"]],
                    "observations": len(case["evidence"]), "human_events": len(history),
                    "decision_authored": bool(decision), "new_scans": 2 if live else 0,
                    **({"artifacts": {r["tool"] + ".sarif": r["source_ref"].split("#")[0]
                                      for r in findings}} if live else {}),
                    "model_requests": trace["investigate"]["model_requests"]}
    finally:
        store.DB = original
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def export_demo(root, destination, receipt):
    """Keep the checkout, classroom receipt and any fresh reports."""
    destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    output = Path(mkdtemp(prefix="penguin-", dir=destination))
    try:
        checkout = output / "repository"
        subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "clone", "--quiet",
                        "--no-local", str(root / "fixture"), str(checkout)],
                       env=environment(), check=True, timeout=30)
        subprocess.run(["git", "-C", str(checkout), "remote", "remove", "origin"],
                       env=environment(), check=True, timeout=10)
        revision = subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"],
                                           env=environment(), text=True, timeout=10).strip()
        if revision != receipt["commit"]:
            raise ValueError("The exported revision changed")
        for name in receipt.get("artifacts", {}):
            if name not in ("semgrep.sarif", "pmd.sarif"):
                raise ValueError("Unexpected classroom artifact")
            shutil.copyfile(root / name, output / name)
        if receipt.get("artifacts"):
            from benchmark.classroom_console import comparison_files
            comparison_files(output)
        (output / "review.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        return output
    except BaseException:
        shutil.rmtree(output)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", choices=(*FIXTURES, "console"))
    parser.add_argument("--decision", choices=("confirmed", "dismissed", "deferred"))
    parser.add_argument("--export", type=Path, help="Keep a Git checkout and review JSON under this folder")
    parser.add_argument("--advisor", action="store_true", help="Ask loopback Qwen for a classroom question")
    args = parser.parse_args()
    if not args.fixture:
        if not sys.stdin.isatty():
            parser.error("Choose a prepared repository with --fixture")
        args.fixture = input("Choose a prepared repository (java / python): ").strip()
        if args.fixture not in FIXTURES:
            parser.error("Unknown prepared repository")
    os.umask(0o077)
    with TemporaryDirectory(prefix="penguin-guided-demo-") as tmp:
        receipt = run(Path(tmp), args.fixture, args.decision)
        if args.advisor:
            import http.client
            from benchmark.classroom_advisor import advise
            try:
                receipt["advisor"] = advise(receipt)
            except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
                receipt["advisor"] = {"status": "unavailable"}
                print("AI review unavailable. Keeping the offline review.", file=sys.stderr)
        print(json.dumps(receipt, indent=2, ensure_ascii=False))
        if args.export:
            print("Saved classroom evidence", export_demo(Path(tmp), args.export, receipt))


if __name__ == "__main__":
    main()
