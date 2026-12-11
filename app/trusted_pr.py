"""Explicit trusted-operator GitHub PR orchestration.

Read current identity, run the existing isolated local worker, verify sealed
evidence, read current identity again, optionally admit atomically to a private
workspace. No target fetch/checkout/build, CI publication, merge or hosted model.
The trusted operator must authorize the repository, local mirror and scope.
"""
import argparse
from contextlib import contextmanager
import json
import os
import re
from pathlib import Path
import sys

from .pr_remote import SHA, scope, fetch_current, currentness_receipt
from .product_pr import run, load_completed, STAGES
from .product_runtime import private_db
from .operational_scan import environment
from .workspace_recovery import private_dir
from .dojo_preflight import local_socket, run_command


def require(ok, message):
    if not ok:
        raise ValueError(message)


@contextmanager
def worker_environment():
    """CLI is single-threaded. Never pass the GitHub token to a child process."""
    original = dict(os.environ)
    safe = environment()
    safe.update(GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0",
                GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                APPSEC_HOSTED_OPT_IN="no")
    os.environ.clear()
    os.environ.update(safe)
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(original)


def verify_local_docker():
    """Refuse an SSH/TCP Docker context before private source is staged.

    The trusted operator must keep Docker context/config unchanged throughout
    execution. This is not a defense against a malicious local Unix proxy.
    """
    name=run_command(["docker","context","show"])
    require(re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",name),"Invalid Docker context")
    return local_socket(run_command(["docker","context","inspect",name,"--format",
                                     "{{.Endpoints.docker.Host}}"]))


def minimal_metadata(expected):
    r = {"id": expected["repository_id"], "full_name": expected["repo"]}
    return {"number": expected["number"], "id": expected["pr_id"],
            "state": "open", "draft": expected["draft"],
            "base": {"repo": dict(r), "sha": expected["base_tip"]},
            "head": {"repo": dict(r), "sha": expected["head"]}}


def local_admit(database, dossier, reports, *, currentness):
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root / "app"), str(root / "deploy")]
    import store
    from pr_store import admit
    old = store.DB
    try:
        store.DB = private_db(database)
        return admit(dossier, reports, currentness=currentness)
    finally:
        store.DB = old


def checked_locations(job, checkout, catalog, cache, database):
    job = Path(job).absolute()
    parent = private_dir(job.parent)
    job = parent / job.name
    checkout = Path(checkout).resolve(strict=True)
    catalog = Path(catalog).absolute()
    require(not catalog.is_symlink(), "Catalog must not be a symlink")
    catalog = catalog.resolve(strict=True)
    cache = Path(cache).resolve(strict=True)
    require(checkout.is_dir() and cache.is_dir() and catalog.is_file(), "Local inputs unavailable")
    require(not job.is_symlink() and (not job.exists() or job.is_dir()),
            "Invalid job path")
    require(job != checkout and checkout not in job.parents and job not in checkout.parents
            and job not in catalog.parents and job not in cache.parents and cache not in job.parents,
            "Job must be independent of target and scanner inputs")
    if job.exists():
        private_dir(job)
    if database is not None:
        database = Path(database).absolute()
        database = private_dir(database.parent) / database.name
        require(database != catalog and database != job and job not in database.parents
                and checkout not in database.parents and cache not in database.parents
                and not database.is_symlink() and (not database.exists() or
                (database.is_file() and database.stat().st_nlink == 1 and
                 not database.stat().st_mode & 0o077)),
                "Independent private workspace required")
        require(not database.exists() or not database.samefile(catalog), "Workspace aliases catalog")
    return job, checkout, catalog, cache, database


def orchestrate(expected, job, checkout, paths, catalog, bandit, cache, *,
                token=None, database=None, consent=False, read=fetch_current,
                scan=run, load=load_completed, admit=local_admit,
                docker_check=verify_local_docker):
    require(consent is True, "Explicit private scan consent required")
    expected = scope(expected)
    require(isinstance(paths, list) and 1 <= len(paths) <= 100
            and all(isinstance(p, str) and p for p in paths)
            and len(set(paths)) == len(paths), "Explicit secret path scope required")
    job, checkout, catalog, cache, database = checked_locations(job, checkout, catalog, cache, database)
    result = {"schema": "appsec.trusted-pr-execution.v1", "status": "incomplete",
              "phase": "pre_scan_currentness", "pr": expected, "remote_reads_attempted": 0,
              "external_writes": 0, "model_requests": 0, "scanner_invocations": 0,
              "admission": "not_performed", "production_approved": False,
              "remote_attestation": False, "review_required": True}
    def current():
        result["remote_reads_attempted"] += 1
        return currentness_receipt(expected, read(expected, token))
    try:
        current()
        result["pre_scan_identity_matched"] = True
        result["phase"] = "local_docker"
        with worker_environment():
            docker_check()
        result["phase"] = "local_worker"
        job.mkdir(mode=0o700, exist_ok=True)
        # Credentials remain in this process, never in scanner/Git environments.
        result["scanner_invocations"] = None
        with worker_environment():
            execution = scan(job, checkout, minimal_metadata(expected), expected["repo"],
                             expected["number"], paths, catalog, bandit, cache)
        result["scanner_invocations"] = execution["new_scanner_invocations"]
        result["worker_status"] = execution["status"]
        require(execution["status"] == "review_ready" and execution["completed"] == list(STAGES),
                "Worker not complete; inspect private job, do not automatically retry")
        result["phase"] = "sealed_evidence"
        dossier, reports = load(job, expected["repo"], expected["number"], expected["head"])
        require(scope(dossier["pr"]) == expected and not dossier.get("synthetic_secret_policy", False)
                and dossier["production_approved"] is False and dossier["review_required"] is True,
                "Sealed job identity or policy differs")
        result["phase"] = "post_scan_currentness"
        currentness = current()
        result["post_scan_identity_matched"] = True
        if database is not None:
            result["phase"] = "private_admission"
            saved = admit(database, dossier, reports, currentness=currentness)
            require(saved["status"] == "admitted_private" and saved["production_approved"] is False,
                    "Local admission result invalid")
            result["admission"] = "admitted_private"
            result["workspace_review_id"] = saved["id"]
            result["admission_replayed"] = saved["replayed"]
            result["currentness_recorded"] = saved.get("currentness_digest") is not None
        result["phase"] = "completed"
        result["status"] = "admitted_current_at_check" if database is not None else "review_ready_current_at_check"
    except Exception as exc:
        # Never log a raw server response, source exception, path or credential.
        result["reason"] = type(exc).__name__
    return result


def publish_sealed(expected, job, database, *, consent=False, token=None, read=fetch_current):
    """Publish a reviewer-approved sealed job on the trusted destination host."""
    result = {"schema": "appsec.trusted-pr-publication.v1", "status": "incomplete",
              "phase": "authorize", "remote_reads_attempted": 0, "scanner_invocations": 0,
              "external_writes": 0, "review_required": True, "production_approved": False,
              "remote_attestation": False}
    try:
        require(consent is True, "Explicit private publication consent required")
        pr = scope(expected)
        merge_base = expected.get("merge_base")
        worker = expected.get("worker_sha256")
        require(isinstance(merge_base, str) and SHA.fullmatch(merge_base) and merge_base != pr["head"]
                and isinstance(worker, str) and re.fullmatch(r"[0-9a-f]{64}", worker),
                "Approved merge base and worker fingerprint required")
        job = private_dir(job)
        database = Path(database).absolute()
        database = private_dir(database.parent) / database.name
        require(job != database and job not in database.parents and not database.is_symlink()
                and (not database.exists() or (database.is_file() and database.stat().st_nlink == 1
                                                and not database.stat().st_mode & 0o077)),
                "Independent private workspace destination required")

        def current():
            result["remote_reads_attempted"] += 1
            return currentness_receipt(pr, read(pr, token))

        result["phase"] = "pre_verification_currentness"
        current()
        result["phase"] = "sealed_evidence"
        with worker_environment():
            sealed, reports = load_completed(job, pr["repo"], pr["number"], pr["head"])
        require(scope(sealed["pr"]) == pr and sealed["pr"]["merge_base"] == merge_base
                and sealed["worker_sha256"] == worker and sealed.get("synthetic_secret_policy") is False
                and sealed["review_required"] is True and sealed["production_approved"] is False,
                "Unapproved sealed identity, worker or policy")
        result["phase"] = "pre_admission_currentness"
        observed = current()
        result["phase"] = "private_admission"
        saved = local_admit(database, sealed, reports, currentness=observed)
        result.update(status="admitted_current_at_check", phase="completed",
                      workspace_review_id=saved["id"], admission_replayed=saved["replayed"],
                      currentness_digest=saved["currentness_digest"], pr=dict(pr, merge_base=merge_base),
                      worker_sha256=worker)
    except Exception as exc:
        result["reason"] = type(exc).__name__
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", required=True)
    p.add_argument("--number", type=int, required=True)
    p.add_argument("--pr-id", type=int, required=True)
    p.add_argument("--repository-id", type=int, required=True)
    p.add_argument("--base-tip", required=True)
    p.add_argument("--head", required=True)
    p.add_argument("--draft", action="store_true")
    p.add_argument("--job", type=Path, required=True)
    p.add_argument("--checkout", type=Path, required=True)
    p.add_argument("--catalog", type=Path, required=True)
    p.add_argument("--bandit-image-id", required=True)
    p.add_argument("--trivy-cache", type=Path, required=True)
    p.add_argument("--secret-path", action="append", required=True)
    p.add_argument("--authorize-private-scan", action="store_true", required=True)
    p.add_argument("--database", type=Path)
    p.add_argument("--admit-private", action="store_true")
    a = p.parse_args()
    os.umask(0o077)
    try:
        require((a.database is not None) == a.admit_private, "Explicit database and admission consent must be paired")
        r = orchestrate(vars(a), a.job, a.checkout, a.secret_path, a.catalog,
                        a.bandit_image_id, a.trivy_cache, token=os.getenv("APPSEC_GITHUB_TOKEN") or None,
                        database=a.database, consent=a.authorize_private_scan)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        r = {"status": "incomplete", "reason": type(exc).__name__, "production_approved": False}
    print(json.dumps(r, indent=2))
    return 0 if r["status"] in ("admitted_current_at_check", "review_ready_current_at_check") else 2


if __name__ == "__main__":
    raise SystemExit(main())
