"""Operator-only two-image rollback rehearsal on the team host."""
import argparse
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import mkdtemp

from app.dojo_preflight import local_socket
from app.dojo_release_prepare import local_prefix
from app.operational_scan import environment
from app.workspace_recovery import private_dir
from benchmark.rc_deployment_smoke import IMAGE_ID, REVISION, ROOT, require, run


def inventory(prefix, *args):
    return subprocess.check_output([*prefix, *args], env=environment(), timeout=15).decode().strip()


def snapshot(prefix):
    def inspect(name):
        fields = "{{.Id}} {{.Image}} {{.State.Running}} {{.State.StartedAt}} {{.RestartCount}}"
        row = inventory(prefix, "inspect", "--type", "container", "--format", fields, name)
        require(len(row.split()) == 5, "Invalid existing service identity")
        return row

    server = inspect("penguin-review-reports-1")
    require(server.split()[2] == "true", "Existing reports service is not running")
    model = inventory(prefix, "ps", "-a", "--filter", "name=^/penguin-model$", "--format", "{{.Names}}")
    require(model in ("", "penguin-model"), "Ambiguous model service")
    connection = http.client.HTTPConnection("127.0.0.1", 18793, timeout=5)
    try:
        connection.request("GET", "/")
        status = connection.getresponse().status
    finally:
        connection.close()
    require(status in (200, 401, 403), "Existing reports service is unavailable")
    return {"reports": server, "model": inspect(model) if model else None, "http_status": status}


def preflight(scratch, revision, endpoint):
    clean = ["git", "--no-replace-objects", "-C", str(ROOT)]
    require(inventory(clean, "rev-parse", "HEAD") == revision and
            not inventory(clean, "status", "--porcelain", "--untracked-files=all"),
            "Clean exact candidate checkout required")
    require(os.geteuid() == 0 and scratch.stat().st_uid == 0, "Root-owned private scratch required")
    prefix = local_prefix() if endpoint is None else ["docker", "--host", local_socket(endpoint)]
    daemon = Path(inventory(prefix, "info", "--format", "{{.DockerRootDir}}"))
    require(daemon.is_absolute() and daemon.is_dir(), "Cannot inspect local Docker storage")
    available = next((int(row.split()[1]) for row in Path("/proc/meminfo").read_text().splitlines()
                      if row.startswith("MemAvailable:")), 0)
    require(available >= 2 * 1024**2 and all(shutil.disk_usage(path).free >= 5 * 1024**3
                                             for path in (scratch, daemon)), "Insufficient rehearsal capacity")
    return prefix


def confirm_receipt(receipt, revision, image, prior_revision, prior_image):
    require(receipt["release_revision"] == revision and receipt["image_id"] == image
            and receipt["previous_release_revision"] == prior_revision and receipt["previous_image_id"] == prior_image
            and all(receipt[k] is True for k in ("two_image_rollback", "compatible_schema",
                                                "later_human_events_preserved", "previous_worker_completed_job",
                                                "forward_job_idempotent", "nonroot_runtime_modes_verified"))
            and all(receipt[k] == 0 for k in ("new_scans", "model_requests", "automatic_decisions"))
            and receipt["production_approved"] is False, "Incomplete rollback receipt")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--private-parent", type=Path, required=True)
    p.add_argument("--revision", required=True)
    p.add_argument("--candidate-image", required=True)
    p.add_argument("--previous-revision", required=True)
    p.add_argument("--previous-image", required=True)
    p.add_argument("--previous-engine", type=Path, required=True)
    p.add_argument("--docker-endpoint")
    p.add_argument("--authorize-isolated-vps-rollback", action="store_true", required=True)
    a = p.parse_args()
    os.umask(0o077)
    phase, scratch, prefix, before, unchanged = "preflight", None, None, None, None
    try:
        require(REVISION.fullmatch(a.revision) and REVISION.fullmatch(a.previous_revision)
                and a.revision != a.previous_revision and IMAGE_ID.fullmatch(a.candidate_image)
                and IMAGE_ID.fullmatch(a.previous_image) and a.candidate_image != a.previous_image,
                "Require distinct immutable images and revisions already present locally")
        parent = private_dir(a.private_parent)
        prefix = preflight(parent, a.revision, a.docker_endpoint)
        scratch = Path(mkdtemp(prefix="appsec-vps-rollback-", dir=parent))
        print(f"Private rollback directory {scratch}", file=sys.stderr, flush=True)
        phase = "before_snapshot"
        before = snapshot(prefix)
        (scratch / "before.json").write_text(json.dumps(before))
        phase = "rehearsal"
        with (scratch / "rehearsal.log").open("x") as log, redirect_stdout(log), redirect_stderr(log):
            receipt = run(scratch / "deployment", a.revision, prefix[-1],
                          candidate_image=a.candidate_image, previous_revision=a.previous_revision,
                          previous_image=a.previous_image, previous_engine=a.previous_engine)
        phase = "receipt"
        confirm_receipt(receipt, a.revision, a.candidate_image, a.previous_revision, a.previous_image)
    except (Exception, KeyboardInterrupt) as exc:
        result = {"status": "incomplete", "phase": phase, "error_type": type(exc).__name__}
    else:
        raw = (scratch / "deployment" / "receipt.json").read_bytes()
        result = {"status": "verified_isolated_vps_two_image_rollback",
                  "revision": a.revision, "previous_revision": a.previous_revision,
                  "image_id": a.candidate_image, "previous_image_id": a.previous_image,
                  "deployment_sha256": hashlib.sha256(raw).hexdigest()}
    finally:
        if before is not None:
            try:
                after = snapshot(prefix)
                (scratch / "after.json").write_text(json.dumps(after))
                unchanged = before == after
            except (OSError, ValueError, subprocess.SubprocessError, http.client.HTTPException):
                unchanged = False
            if not unchanged:
                result.update(status="incomplete", phase="after_snapshot")
    result.update(schema="penguin.team-vps-rollback.v1", existing_services_unchanged=unchanged,
                  production_approved=False)
    if scratch is not None:
        with (scratch / "summary.json").open("x") as stream:
            json.dump(result, stream, indent=2)
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "verified_isolated_vps_two_image_rollback" else 2


if __name__ == "__main__":
    raise SystemExit(main())
