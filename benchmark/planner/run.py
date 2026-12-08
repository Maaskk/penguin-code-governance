"""Bounded A1 planner for the pinned public development subset. No target code execution."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

import provider
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "app"))
from review import read_scan

PIN = "cf1a3e951c25e07dee587d5d6f5474f22f81928c"
SOURCE = "src/main/java/org/owasp/benchmark/testcode/"
FILES = Path(__file__).with_name("development-files.txt")
CONFIG = {"semgrep": ROOT/"app/rules.yml", "pmd": ROOT/"benchmark/pmd.xml"}
IMAGES = {"semgrep": "semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8",
          "pmd": "pmdcode/pmd@sha256:bafb2fb0fd8754e4fd197aea46265ad623fd4fb2341aa788144f64edfbe3d30e"}


def contract(mode, model):
    files = [FILES, Path(__file__), Path(provider.__file__), ROOT/"app/review.py", ROOT/"app/sarif_levels.py", ROOT/"app/hosted_budget.py", *CONFIG.values()]
    return dict(commit=PIN, mode=mode, model=model, images=IMAGES,
                budget=[str(provider.budget_settings(model)[0]), provider.budget_settings(model)[1]] if mode == "hosted" else None,
                hashes={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in files})


def save(path, state):
    temp = path.with_suffix(".tmp")
    with temp.open("w") as out:
        json.dump(state, out, indent=2)
        out.flush()
        os.fsync(out.fileno())
    os.replace(temp, path)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


@contextmanager
def snapshot(checkout):
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        folder.chmod(0o755)
        for name in FILES.read_text().splitlines():
            blob = subprocess.check_output(["git", "--no-replace-objects", "-C", str(checkout), "cat-file",
                                            "blob", PIN+":"+SOURCE+name], timeout=30)
            (folder/name).write_bytes(blob)
            (folder/name).chmod(0o444)
        yield folder


def scan(engine, folder, out):
    # Engine, image, policy and command are selected from this trusted module.
    job = "audit-benchmark-" + uuid.uuid4().hex
    policy = CONFIG[engine]
    args = ["docker", "run", "--name", job, "--pull=never", "--rm", "--network", "none",
            "--cpus=1", "--memory=900m", "--pids-limit=160", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "-v", f"{folder}:/src:ro",
            "-v", f"{policy}:/policy{policy.suffix}:ro"]
    if engine == "semgrep":
        args += [IMAGES[engine], "semgrep", "scan", "--metrics=off", "--disable-version-check",
                 "--config", "/policy.yml", "--sarif", "/src"]
    else:
        args += ["-e", "JAVA_OPTS=-Xmx420m", IMAGES[engine], "check", "-d", "/src", "-R", "/policy.xml",
                 "-f", "sarif", "--no-progress", "--no-cache", "--no-fail-on-violation"]
    with out.open("wb") as raw, out.with_suffix(".log").open("wb") as log:
        try:
            code = subprocess.run(args, stdout=raw, stderr=log, timeout=240).returncode
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", job], stdout=log, stderr=log, timeout=20, check=False)
            code = 124
        except FileNotFoundError:
            code = 127
    out.with_suffix(".exitcode").write_text(str(code))
    _, receipt = read_scan(out)
    return receipt


def drive(path, scope, run_tool, decide=None):
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = json.loads(path.read_text()) if path.exists() else {
            "contract":scope, "calls":0, "events":[], "status":"ready",
            "engines":{k:"pending" for k in provider.ENGINES}, "attempts":{k:0 for k in provider.ENGINES}}
        if state["contract"] != scope:
            raise ValueError("Checkpoint belongs to a different execution contract")
        for event in state["events"]:
            if event["kind"] == "scan":
                raw = path.parent / event["artifact"]
                if read_scan(raw)[1] != event["receipt"]:
                    raise ValueError("Checkpoint evidence has changed")
        if state["status"] in {"parsed", "stopped", "provider_in_flight", "scanner_in_flight", "budget_exhausted"}:
            return state
        while True:
            available = [k for k,v in state["engines"].items() if v != "parsed" and state["attempts"][k] < 2]
            if all(v == "parsed" for v in state["engines"].values()):
                state["status"] = "parsed"
                break
            if not available or (decide and state["calls"] >= 4):
                state["status"] = "budget_exhausted"
                break
            if decide:
                state["calls"] += 1
                state["status"] = "provider_in_flight"
                save(path, state)
                start = time.monotonic()
                try:
                    selected, usage = decide(state["engines"].copy(), available.copy())
                except provider.Unavailable as exc:
                    state["events"].append(dict(kind="provider_error", reason=str(exc)))
                    state["status"] = "provider_blocked"
                    break
                if selected not in [*available, "stop"]:
                    raise ValueError("Action outside capability set")
                state["events"].append(dict(kind="model_choice", allowed=available, action=selected,
                                            usage=usage, latency_ms=round((time.monotonic()-start)*1000)))
                if selected == "stop":
                    state["status"] = "stopped"
                    break
            else:
                selected = min(available, key=state["attempts"].get)
            state["attempts"][selected] += 1
            state["status"] = "scanner_in_flight"
            save(path, state)
            raw = path.parent/f"{selected}-{state['attempts'][selected]}.sarif"
            start = time.monotonic()
            receipt = run_tool(selected, raw)
            state["engines"][selected] = "incomplete" if receipt["issues"] else "parsed"
            state["events"].append(dict(kind="scan", engine=selected, artifact=raw.name, receipt=receipt,
                                        latency_ms=round((time.monotonic()-start)*1000)))
            state["status"] = "ready"
            save(path, state)
        save(path, state)
        return state


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--checkout", required=True, type=Path)
    cli.add_argument("--output", required=True, type=Path)
    cli.add_argument("--mode", choices=("deterministic","hosted"), required=True)
    opts = cli.parse_args()
    opts.output.mkdir(mode=0o700, parents=True, exist_ok=True)
    model = None
    if opts.mode == "hosted":
        try:
            model = provider.settings()
        except provider.Unavailable as exc:
            print(json.dumps({"status":"blocked","reason":str(exc),"provider_requests":0}))
            return 2
    with snapshot(opts.checkout) as folder:
        state = drive(opts.output/"checkpoint.json", contract(opts.mode, model),
                      lambda engine, out: scan(engine, folder, out),
                      provider.choose if opts.mode == "hosted" else None)
    print(json.dumps({k:state[k] for k in ("status","calls","engines","attempts")}))
    return 0 if state["status"] == "parsed" else 2


if __name__ == "__main__":
    sys.exit(main())
