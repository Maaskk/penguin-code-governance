"""Operator-selected public course tools, invoked by the durable audit worker."""
import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import tempfile

from .receipt import PUBLIC_DIGEST, load_cases, digest
ROOT = Path(__file__).resolve().parents[2]

# Pin the admitted scanner report separately from its derived feedback receipt.
# Supplied at installation from the packaged original public scanner artifacts.
def public_report():
    from benchmark.replay_investigations import ARTIFACTS, PIN, SOURCE
    from app.review import read_scan
    from app.agents import audit
    paths = {name:SOURCE+name for name in (ROOT/"benchmark/planner/development-files.txt").read_text().splitlines()}
    findings = []
    for tool,(sha,rule) in ARTIFACTS.items():
        rows,receipt = read_scan(ROOT/"docs/research/r0"/("head-"+tool+".sarif"))
        if receipt["sha256"] != sha or receipt["issues"]:
            raise ValueError("public_artifact_integrity")
        for row in rows:
            if row["rule"].rsplit(".",1)[-1]==rule:
                findings.append(dict(row,tool=tool,file=paths[row["file"]],state="Snapshot"))
    expected = audit({"repo":"OWASP-Benchmark/BenchmarkJava","commit":PIN,"tools":{"semgrep":"complete","pmd":"complete"},"findings":findings})
    return expected


def allowed_report(report, restricted):
    expected = public_report()
    if (restricted
        or any(report.get(k)!=expected[k] for k in ("repo","commit","tools","findings","reviews"))):
        raise ValueError("public_receipt_only")
    return expected


def execute(report, restricted, check, analytics=False):
    allowed_report(report, restricted)
    check()
    started=time.monotonic()
    # The operator configures an isolated interpreter. The request cannot select it.
    python=os.environ.get("APPSEC_COURSE_PYTHON")
    if not python or not Path(python).is_absolute() or not Path(python).is_file():
        raise ValueError("course_runtime_unavailable")
    module="benchmark.course_worker"
    args=[python,"-E","-s","-m",module]
    if analytics:
        args.append("--sandbox")
    env={k:os.environ[k] for k in ("SYSTEMROOT","WINDIR","PATH","DOCKER_CONFIG") if k in os.environ}
    # This process reads only the pinned packaged receipt. Input report stays in the worker.
    with tempfile.TemporaryFile() as output:
        proc=subprocess.Popen(args,cwd=ROOT,env=env,stdin=subprocess.DEVNULL,stdout=output,stderr=subprocess.DEVNULL)
        try:
            while proc.poll() is None:
                check()
                if time.monotonic()-started>45:
                    raise TimeoutError("course_runtime_timeout")
                if output.tell()>65536:
                    raise ValueError("course_output_budget")
                time.sleep(0.05)
            output.seek(0)
            raw=output.read(65537)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    check()
    if proc.returncode or len(raw)>65536:
        raise ValueError("course_runtime_failed")
    value=json.loads(raw)
    cases=load_cases()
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
    if value.get("totals")!=expected:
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
