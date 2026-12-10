"""Run with PYTHONPATH=deploy:app python -m deploy.audit_worker from a trusted checkout."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import tempfile
import time

import audit_jobs as queue
import store
from workspace import authorized_report
from app import audit_execution as engine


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


def process(job, root, checkout):
    def check():
        with store.database() as db:
            current = queue.select_job(db,job["run"],job["id"])
        if current["status"] != "running":
            raise Stopped()
        if time.time() >= current["deadline"]:
            raise TimeoutError()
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
        except ValueError:
            finish_failure(job,"failed","checkpoint_integrity")
            return
        started = time.time()
        new = None
        if stage == "collect":
            if job["profile"] != "admitted_evidence":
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
            body = engine.investigate(report,checkout,folder,job["inference"],check,restricted)
        else:
            body = engine.write_up(report,outputs["investigate"])
        check()
        body.update(started_at=started,duration_ms=round((time.time()-started)*1000))
        with store.database() as db:
            db.execute("BEGIN IMMEDIATE")
            current = queue.select_job(db,job["run"],job["id"])
            if current["status"] != "running" or current["version"] != job["version"]:
                raise Stopped()
            if stage == "collect":
                if new is not None:
                    key = store.publish(new,db=db,public_snapshot=True)
                body.update(report_id=key,report_sha=queue.digest(authorized_report(db,key)))
            raw = json.dumps(body,allow_nan=False)
            if len(raw.encode()) > 8*1024*1024:
                raise ValueError("Checkpoint exceeds budget")
            db.execute("INSERT INTO audit_steps VALUES(?,?,?,?)",(job["id"],job["cursor"],raw,queue.digest(body)))
            state = "review_ready" if stage == "report" else "running"
            db.execute("UPDATE audit_jobs SET status=?,report_id=?,cursor=cursor+1,version=version+1 WHERE id=?",
                       (state,key,job["id"]))
            job = queue.select_job(db,job["run"],job["id"])


def drain(root, checkout=None, *, once=False):
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    if root.is_symlink() or root.stat().st_mode & 0o077:
        raise ValueError("Private worker state directory required")
    with Path(str(store.DB)+".worker.lock").open("a") as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        count = 0
        while (job := claim()) is not None:
            try:
                process(job,root,checkout)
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
    parser.add_argument("--watch",action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    while True:
        drain(args.state,args.public_checkout)
        if not args.watch:
            break
        time.sleep(2)
