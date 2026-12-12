"""Run with PYTHONPATH=deploy:app python -m deploy.audit_worker from a trusted checkout."""
import argparse
from contextlib import nullcontext
import fcntl
import json
import os
from pathlib import Path
import tempfile
import time

import audit_jobs as queue
import operations_api
from app import fresh_bandit, fresh_pmd, fresh_semgrep
import store
from workspace import authorized_report
from app import audit_execution as engine
from app.audit_repository import enrollment, scan_pair, scan_full_pair, verify_pair_artifacts


class Stopped(Exception):
    pass


def claim():
    with store.database() as db:
        queue.schema(db)
        db.execute("BEGIN IMMEDIATE")
        # The caller owns the database-specific OS lock. No other worker can be alive here.
        db.execute("""UPDATE audit_jobs SET status='interrupted',version=version+1,
            issue=CASE WHEN cursor=2 AND inference='hosted' THEN 'uncertain_model_dispatch'
                       ELSE 'worker_interrupted' END WHERE status='running'""")
        db.execute("""UPDATE audit_jobs SET status='timed_out',issue='deadline',version=version+1
                      WHERE status='queued' AND deadline<=?""",(int(time.time()),))
        row = db.execute("SELECT run,id FROM audit_jobs WHERE status='queued' ORDER BY rowid LIMIT 1").fetchone()
        if not row:
            return None
        db.execute("UPDATE audit_jobs SET status='running',version=version+1 WHERE id=?",(row[1],))
        return queue.select_job(db,*row)


def finish_failure(job, state, issue):
    with store.database() as db:
        db.execute("UPDATE audit_jobs SET status=?,issue=?,version=version+1 WHERE id=? AND status='running'",
                   (state,issue,job["id"]))


def scanner_row(item, semgrep, bandit=None):
    row = {key: item[key] for key in ("id", "run", "repo_id", "repo", "base", "head", "version")}
    python = all(path.endswith(".py") for path in item["paths"])
    row["binding"] = None if python else queue.digest(item)
    if semgrep:
        row["semgrep"] = {"version": semgrep["version"],
                          "binding": "semgrep:" + queue.digest([item, semgrep])}
    if python and bandit:
        row["bandit"] = {"version": bandit["version"],
                         "binding": "bandit:" + queue.digest([item, bandit])}
        row["version"] = bandit["version"]
    return row


def scan_java_pair(item, semgrep, batch, check, restricted):
    pmd, collect = fresh_pmd.scan(item, batch, check, restricted)
    semantic, second = fresh_semgrep.scan(item, semgrep, batch, check, restricted)
    if collect["source_manifest"] != second["source_manifest"]:
        raise ValueError("Paired scanners must read the same approved source")
    collect["scanners"].update(second["scanners"])
    pmd.update(title="Fresh PMD and Semgrep comparison", tools={**pmd["tools"], **semantic["tools"]},
               coverage={**pmd["coverage"], **semantic["coverage"]},
               findings=pmd["findings"] + semantic["findings"])
    return pmd, collect


def process(job, root, checkout, registry, telemetry=None, fresh=(), semgrep=None, bandit=None):
    def check():
        with store.database() as db:
            current = queue.select_job(db,job["run"],job["id"])
        if current["status"] != "running":
            raise Stopped()
        if time.time() >= current["deadline"]:
            raise TimeoutError()
    fresh_item = None
    scanner = next((tool for tool, profile in operations_api.SCANNER_PROFILES.items()
                    if job["profile"].startswith(profile + ":")), None)
    if scanner is not None:
        with store.database() as db:
            operations_api.schema(db)
            selected = db.execute("SELECT pair,binding FROM fresh_runs WHERE id=?", (job["id"],)).fetchone()
        fresh_item = next((row for row in fresh if selected == (row["id"],
                          operations_api.scanner_binding(scanner_row(row, semgrep, bandit), scanner))
                     and row["run"] == job["run"]), None)
        if not fresh_item:
            finish_failure(job, "failed", "fresh_enrollment_changed")
            return
    folder = root/job["id"]
    folder.mkdir(mode=0o700,exist_ok=True)
    while job["cursor"] < len(queue.STAGES):
        stage = queue.STAGES[job["cursor"]]
        try:
            check()
            with store.database() as db:
                outputs = queue.steps(db,job)
                key = job["report_id"] or job["run"]
                report = authorized_report(db,key)
                expected = outputs["collect"]["report_sha"] if outputs else job["source_sha"]
                if queue.digest(report) != expected:
                    raise ValueError("Report changed")
                restricted = store.secret_paths(report,db)
                if fresh_item and outputs:
                    directory = outputs["collect"]["artifact_directory"]
                    batch = folder / directory
                    if Path(directory).name != directory or not directory.startswith("scan-") or batch.is_symlink():
                        raise ValueError("Invalid fresh artifact directory")
                    tools = operations_api.JAVA_PAIR_TOOLS if scanner == "java_pair" else (scanner,)
                    for tool in tools:
                        fresh_pmd.verify(batch, outputs["collect"], tool)
                if outputs and job["profile"].startswith("enrolled_"):
                    collected=outputs["collect"]
                    item=enrollment(registry,report)
                    if queue.digest(item)!=collected.get("enrollment_sha256"):
                        raise ValueError("Enrollment changed since collection")
                    directory=collected["artifact_directory"]
                    if Path(directory).name!=directory or not directory.startswith("scan-"):
                        raise ValueError("Invalid collection directory")
                    batch=folder/directory
                    if batch.is_symlink() or not batch.is_dir():
                        raise ValueError("Missing collection directory")
                    verify_pair_artifacts(batch,collected)
                    if job["profile"]=="enrolled_full":
                        secret_report=authorized_report(db,collected["restricted_report_id"])
                        if queue.digest(secret_report)!=collected["restricted_report_sha"]:
                            raise ValueError("Restricted evidence changed")
        except ValueError:
            finish_failure(job,"failed","checkpoint_integrity")
            return
        with (telemetry.stage(job["id"],stage) if telemetry and not telemetry.failed else nullcontext()) as span:
            started = time.time()
            new = None
            secret_new = None
            if stage == "collect":
                if fresh_item:
                    with store.database() as db:
                        restricted |= store.secret_paths(dict(report, commit=fresh_item["base"]), db)
                    batch = Path(tempfile.mkdtemp(prefix="scan-", dir=folder))
                    if scanner == "java_pair":
                        new, body = scan_java_pair(fresh_item, semgrep, batch, check, restricted)
                    elif scanner == "bandit":
                        new, body = fresh_bandit.scan(fresh_item, bandit, batch, check, restricted)
                    elif scanner == "semgrep":
                        new, body = fresh_semgrep.scan(fresh_item, semgrep, batch, check, restricted)
                    else:
                        new, body = fresh_pmd.scan(fresh_item, batch, check, restricted)
                    body["artifact_directory"] = batch.name
                elif job["profile"].startswith("enrolled_"):
                    item = enrollment(registry,report)
                    with store.database() as db:
                        restricted |= store.secret_paths(dict(report,commit=item["base"]),db)
                    batch = Path(tempfile.mkdtemp(prefix="scan-",dir=folder))
                    if job["profile"]=="enrolled_full":
                        new,secret_new,body=scan_full_pair(item,batch,check,restricted)
                    else:
                        new,body=scan_pair(item,batch,check,restricted)
                    body["enrollment_sha256"] = queue.digest(item)
                    body["artifact_directory"] = batch.name
                elif job["profile"] != "admitted_evidence" and not job["profile"].startswith("public_course_"):
                    if not checkout or restricted:
                        raise ValueError("Fresh public scan unavailable")
                    batch = Path(tempfile.mkdtemp(prefix="scan-",dir=folder))
                    new,body = engine.live_java(report,checkout,batch,check,context=job["profile"]=="public_java_context")
                    body["artifact_directory"] = batch.name
                else:
                    body = {"scanners":{tool:{"origin":"admitted_artifact","status":status,
                            "coverage":report.get("coverage",{}).get(tool)} for tool,status in report["tools"].items()},
                            "diagnostics":report.get("codeql_diagnostics",[])}
                body["agent"] = "Lanceur-Analyseurs"
            elif stage == "correlate":
                body = engine.grouping(report)
            elif stage == "investigate":
                if engine.grouping(report) != {k:v for k,v in outputs["correlate"].items()
                                               if k not in ("duration_ms","started_at","telemetry")}:
                    raise ValueError("Correlation handoff differs")
                local = fresh_item["checkout"] if fresh_item else None
                if job["profile"].startswith("enrolled_"):
                    item = enrollment(registry,report)
                    if queue.digest(item) != outputs["collect"].get("enrollment_sha256"):
                        raise ValueError("Enrollment changed since collection")
                    with store.database() as db:
                        restricted |= store.secret_paths(dict(report,commit=item["base"]),db)
                    if job["profile"]=="enrolled_full":
                        restricted |= set(item["full_scan"]["secret_paths"])
                    local = item["checkout"]
                if job["profile"].startswith("public_course_"):
                    from app.course_mcp.worker import execute
                    course = execute(report,restricted,check,analytics=job["profile"]=="public_course_analytics")
                    body = engine.investigate(report,None,folder,"offline",check,restricted)
                    body["course"] = course
                else:
                    body = engine.investigate(report,checkout,folder,job["inference"],check,restricted,local=local)
            else:
                body = engine.write_up(report,outputs["investigate"])
                if "course" in outputs["investigate"]:
                    body["course"] = outputs["investigate"]["course"]
                if "ecosystem" in outputs["collect"]:
                    body["ecosystem"]=outputs["collect"]["ecosystem"]["tools"]
            check()
            body.update(started_at=started,duration_ms=round((time.time()-started)*1000))
            if span:
                body["telemetry"] = span
            with store.database() as db:
                db.execute("BEGIN IMMEDIATE")
                current = queue.select_job(db,job["run"],job["id"])
                if current["status"] != "running" or current["version"] != job["version"]:
                    raise Stopped()
                if stage == "collect":
                    if secret_new is not None:
                        secret_key=store.publish(secret_new,db=db)
                        body.update(restricted_report_id=secret_key,restricted_report_sha=queue.digest(authorized_report(db,secret_key)))
                    if new is not None:
                        key = store.publish(new,db=db,public_snapshot=job["profile"].startswith("public_java"),
                                            attempt=job["id"] if fresh_item else None)
                    body.update(report_id=key,report_sha=queue.digest(authorized_report(db,key)))
                raw = json.dumps(body,allow_nan=False)
                if len(raw.encode()) > 8*1024*1024:
                    raise ValueError("Checkpoint exceeds budget")
                db.execute("INSERT INTO audit_steps VALUES(?,?,?,?)",(job["id"],job["cursor"],raw,queue.digest(body)))
                state = "review_ready" if stage == "report" else "running"
                db.execute("UPDATE audit_jobs SET status=?,report_id=?,cursor=cursor+1,version=version+1 WHERE id=?",
                           (state,key,job["id"]))
                job = queue.select_job(db,job["run"],job["id"])


def worker_catalog(db, fresh, semgrep=None, telemetry=False, bandit=None):
    visible = []
    for item in fresh:
        try:
            report = authorized_report(db, item["run"])
        except queue.HTTPException as exc:
            if exc.status_code != 404:
                raise
            continue
        if (item["repo"], item["head"]) != (report["repo"], report["commit"]):
            continue
        if "gitleaks" in report["tools"]:
            continue
        row = scanner_row(item, semgrep, bandit)
        if telemetry:
            row["telemetry"] = True
        visible.append(row)
    db.execute("INSERT OR REPLACE INTO fresh_worker VALUES(1,?,?)",
               (int(time.time()), json.dumps(visible)))


def drain(root, checkout=None, *, registry=None, once=False, telemetry=None, fresh=(), semgrep=None, bandit=None):
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    if root.is_symlink() or root.stat().st_mode & 0o077:
        raise ValueError("Private worker state directory required")
    with Path(str(store.DB)+".worker.lock").open("a") as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        if os.getenv("APPSEC_FRESH_PMD") or fresh:
            with store.database() as db:
                operations_api.schema(db)
                worker_catalog(db, fresh, semgrep, telemetry is not None and not telemetry.failed, bandit)
        count = 0
        while (job := claim()) is not None:
            try:
                with (telemetry.job(job["id"]) if telemetry and not telemetry.failed else nullcontext()):
                    process(job,root,checkout,registry,telemetry,fresh,semgrep,bandit)
            except Stopped:
                pass
            except Exception as error:
                with store.database() as db:
                    current = queue.select_job(db,job["run"],job["id"])
                uncertain = current["cursor"]==2 and current["inference"]=="hosted"
                timed = isinstance(error,TimeoutError)
                finish_failure(job,"timed_out" if timed else "failed","uncertain_model_dispatch" if uncertain
                               else "deadline" if timed else "stage_error_"+type(error).__name__)
            count += 1
            if once:
                break
        return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state",type=Path,required=True)
    parser.add_argument("--public-checkout",type=Path)
    parser.add_argument("--registry",type=Path,help="Private operator-controlled repository enrollments")
    parser.add_argument("--watch",action="store_true")
    exporter = parser.add_mutually_exclusive_group()
    exporter.add_argument("--otel-file",type=Path,help="Optional new private local OpenTelemetry JSONL export")
    exporter.add_argument("--otel", action="store_true", help="Create a private span log under the worker state")
    args = parser.parse_args()
    os.umask(0o077)
    telemetry=None
    if args.otel or args.otel_file:
        from app.audit_telemetry import Telemetry
        destination = args.otel_file
        if args.otel:
            args.state.mkdir(mode=0o700, parents=True, exist_ok=True)
            if args.state.is_symlink() or args.state.stat().st_mode & 0o077:
                raise ValueError("Private worker state directory required")
            destination = Path(tempfile.mkdtemp(prefix="otel-", dir=args.state)) / "spans.jsonl"
        telemetry = Telemetry(destination)
    fresh = fresh_pmd.catalog(os.getenv("APPSEC_FRESH_PMD"), lambda: None)
    try:
        semgrep = fresh_semgrep.runtime(os.getenv("APPSEC_FRESH_SEMGREP"))
    except (OSError, ValueError, TypeError):
        print("Semgrep disabled because the worker could not verify its runtime", flush=True)
        semgrep = None
    try:
        bandit = fresh_bandit.runtime(os.getenv("APPSEC_FRESH_BANDIT"))
    except (OSError, ValueError, TypeError):
        print("Bandit disabled because the worker could not verify its runtime", flush=True)
        bandit = None
    try:
        while True:
            drain(args.state,args.public_checkout,registry=args.registry,telemetry=telemetry,
                  fresh=fresh,semgrep=semgrep,bandit=bandit)
            if not args.watch:
                break
            time.sleep(2)
    finally:
        if telemetry:
            telemetry.close()
            if telemetry.failed:
                raise RuntimeError("Local span export incomplete")
