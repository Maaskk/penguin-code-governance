"""Operator-selected public course tools, invoked by the durable audit worker."""
import json
import os
from pathlib import Path
import subprocess
import time
import selectors
import signal

from .receipt import PUBLIC_DIGEST, load_cases, digest
from app.course_admission import allowed_report
ROOT = Path(__file__).resolve().parents[2]

def execute(report, restricted, check, analytics=False):
    allowed_report(report, restricted)
    cases = load_cases()
    check()
    started=time.monotonic()
    # The operator configures an isolated interpreter. The request cannot select it.
    python=os.environ.get("APPSEC_COURSE_PYTHON")
    if not python or not Path(python).is_absolute() or not Path(python).is_file():
        raise ValueError("course_runtime_unavailable")
    module="benchmark.course_worker"
    args=[python,"-E","-s","-B","-m",module]
    if analytics:
        args.append("--sandbox")
    env={k:os.environ[k] for k in ("SYSTEMROOT","WINDIR","PATH","DOCKER_CONFIG") if k in os.environ}
    if analytics and "APPSEC_COURSE_IMAGE_PROFILE" in os.environ:
        env["APPSEC_COURSE_IMAGE_PROFILE"] = os.environ["APPSEC_COURSE_IMAGE_PROFILE"]
    # This process reads only the pinned packaged receipt. Input report stays in the worker.
    raw = bytearray()
    with subprocess.Popen(args, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          start_new_session=True) as proc, selectors.DefaultSelector() as ready:
        try:
            ready.register(proc.stdout, selectors.EVENT_READ)
            while ready.get_map() or proc.poll() is None:
                check()
                if time.monotonic() - started > 45:
                    raise TimeoutError("course_runtime_timeout")
                if not ready.get_map():
                    time.sleep(0.05)
                    continue
                for key, _ in ready.select(0.05):
                    chunk = os.read(key.fd, min(8192, 65537 - len(raw)))
                    if not chunk:
                        ready.unregister(key.fileobj)
                    raw.extend(chunk)
                    if len(raw) > 65536:
                        raise ValueError("course_output_budget")
        finally:
            if proc.poll() is None:
                # Let the runner clean up its named guest before forcing termination.
                proc.terminate()
                try:
                    proc.wait(timeout=9)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
    check()
    if proc.returncode:
        raise ValueError("course_runtime_failed")
    value=json.loads(raw)
    rows=value.get("cases",[])
    if value.get("receipt_digest")!=PUBLIC_DIGEST or len(rows)!=8 or len({r["case"] for r in rows})!=8:
        raise ValueError("course_output_integrity")
    for row in rows:
        original=cases[row["case"]]
        if row!={"case":row["case"],"V1":{"levels":original["levels"],"priority":original["priority"]},
                 "V2":{"source_status":original["source_status"],"applicability":original["asvs"]},
                 "report_critique":None,"human_decision":None,"review_required":True}:
            raise ValueError("course_output_integrity")
    expected={"disagreements":8,"by_scanners":{"1":0,"2":8,"3":0,"4":0},
              "by_evidence":{"verified":0,"unknown":8}}
    if (value.get("totals") != expected
            or value.get("analytics") != ("docker" if analytics else "local_reference")):
        raise ValueError("course_totals_integrity")
    reflection=value.get("reflection",{})
    if (reflection.get("status")!="objective_checks" or reflection.get("model_requests")!=0
        or reflection.get("independent_human_labels") is not False
        or reflection.get("totals")!={"V1":{"failures":8,"measured":40,"unjudged":16},
                                     "V2":{"failures":0,"measured":40,"unjudged":16}}):
        raise ValueError("course_reflection_integrity")
    return {"schema":"appsec.course-worker.v1","status":"verified_public_scope",
            "agent":"Évaluateur-Sévérité","tool":"mcp.public_sast",
            "receipt_digest":PUBLIC_DIGEST,"output_digest":digest(value),
            "cases":8,"disagreements":8,"source_unknown":8,"asvs_unknown":8,
            "analytics":"verified" if analytics else "not_requested",
            "reflection":reflection,"model_requests":0,"review_required":True,
            "duration_ms":round((time.monotonic()-started)*1000)}
