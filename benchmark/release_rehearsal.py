"""Rehearse packaged service upgrade/rollback on disposable database copies.

Only trusted, explicit Git revisions of this engine are executed. Extract the
flat COPY payload declared by deploy/Dockerfile; never checkout target code.
No Docker build, image pull, service cutover, model call or external request.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from app.course_admission import PUBLIC_INPUTS
from app.workspace_recovery import backup, restore, verify, file_identity

ROOT = Path(__file__).resolve().parents[1]
PREVIOUS = "17318fc8626e83bf361424220023a471a9209241"
MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 16 * 1024 * 1024
SHA = re.compile(r"[0-9a-f]{40}")
PATH = re.compile(r"(?:app|deploy)/[A-Za-z0-9_]+\.(?:py|html)")
REQUIRED = {"server.py", "store.py", "accounts.py", "workspace.py", "pr_store.py",
            "pr_api.py", "product_review_api.py", "workspace.html", "review.html"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def git(root, *args):
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    return subprocess.check_output(["git", "--no-replace-objects", "--literal-pathspecs",
                                    "-C", str(root), *args], env=env,
                                   stderr=subprocess.DEVNULL, timeout=15)


def blob(root, commit, path):
    require(isinstance(commit, str) and SHA.fullmatch(commit), "Full engine commit required")
    raw = git(root, "ls-tree", "-z", commit, "--", path)
    require(raw.endswith(b"\0") and raw.count(b"\0") == 1, "Ambiguous release path")
    header, name = raw[:-1].split(b"\t", 1)
    mode, kind, oid = header.decode("ascii").split()
    require(mode in ("100644", "100755") and kind == "blob" and SHA.fullmatch(oid)
            and name.decode("utf-8") == path, "Release file is not a regular tracked blob")
    size = int(git(root, "cat-file", "-s", oid))
    require(0 < size <= MAX_FILE, "Release blob exceeds byte budget")
    data = git(root, "cat-file", "blob", oid)
    require(len(data) == size, "Release blob size mismatch")
    return data


def copy_sources(dockerfile):
    """Support the current deliberately narrow flat COPY syntax, fail closed."""
    require(isinstance(dockerfile, str) and len(dockerfile) <= 16384,
            "Invalid Dockerfile")
    lines = [x.strip() for x in dockerfile.splitlines() if x.strip() and not x.lstrip().startswith("#")]
    copies = [x for x in lines if re.match(r"(?i)^copy\b", x)]
    require(len(copies) == 1 and copies[0].startswith("COPY ") and
            not any(re.match(r"(?i)^add\b", x) for x in lines),
            "Unsupported release COPY layout")
    fields = copies[0].split()[1:]
    if fields and fields[0] == "--chmod=0644":
        fields = fields[1:]
    require(fields and fields[-1] == "./" and 1 <= len(fields[:-1]) <= 64,
            "Expected flat deployment copy")
    sources = fields[:-1]
    require(all(PATH.fullmatch(p) or p in PUBLIC_INPUTS for p in sources) and len(set(sources)) == len(sources),
            "Unsupported release source path")
    names = [Path(p).name for p in sources]
    require(len(set(names)) == len(names) and REQUIRED <= set(names),
            "Deployment name collision or missing required files")
    return sources


def stage(root, commit, destination):
    require(isinstance(commit,str) and SHA.fullmatch(commit), "Full engine commit required")
    require(git(root, "cat-file", "-t", commit).strip() == b"commit",
            "Expected trusted engine commit object")
    dockerfile = blob(root, commit, "deploy/Dockerfile")
    sources = copy_sources(dockerfile.decode("utf-8"))
    destination = Path(destination)
    destination.mkdir(mode=0o700)
    files = []
    total = 0
    for source in sources:
        data = blob(root, commit, source)
        total += len(data)
        require(total <= MAX_TOTAL, "Deployment payload exceeds budget")
        name = Path(source).name
        with (destination / name).open("xb") as f:
            f.write(data)
        files.append({"source": source, "name": name, "sha256": hashlib.sha256(data).hexdigest(),
                      "bytes": len(data)})
    return {"commit": commit, "dockerfile_sha256": hashlib.sha256(dockerfile).hexdigest(),
            "files": files, "total_bytes": total}


def verify_stage(destination, manifest):
    destination = Path(destination)
    require({p.name for p in destination.iterdir()} == {f["name"] for f in manifest["files"]},
            "Deployment file set differs")
    for row in manifest["files"]:
        p = destination / row["name"]
        require(p.is_file() and not p.is_symlink() and p.stat().st_size == row["bytes"]
                and hashlib.sha256(p.read_bytes()).hexdigest() == row["sha256"],
                "Deployment payload differs")


# Run with -I, insert only the staged flat payload into sys.path. The probe
# code is trusted engine code; imported service modules are exact Git blobs.
PROBE = r"""
import json,sys
from pathlib import Path
root=Path(sys.argv[1]).resolve()
sys.path.insert(0,str(root))
import server,store
from fastapi.testclient import TestClient
assert Path(server.__file__).resolve().parent==root
assert Path(store.__file__).resolve().parent==root
reader=("reader","disposable-pr-acceptance-password")
writer=("recovery-reviewer","disposable-pr-acceptance-password")
other=("other","disposable-pr-acceptance-password")
expected=int(sys.argv[2])
append=sys.argv[3]=="yes"
with TestClient(server.app,base_url="http://localhost") as c:
    endpoint="/api/workspace/pr-reviews/"
    assert c.get(endpoint+"list").status_code==401
    rows=c.get(endpoint+"list",auth=reader)
    assert rows.status_code==200 and rows.json()["total"]==1
    item=rows.json()["items"][0]
    assert c.get(endpoint+item["id"],auth=other).status_code==404
    assert c.get(endpoint+"list",auth=other).json()["total"]==0
    for label,key in item["run_ids"].items():
        receipt=c.get(f"/api/workspace/{key}/product-reviews",auth=reader)
        assert receipt.status_code==200 and receipt.json()["total"]==1
        assert len(receipt.json()["items"][0]["cases"])==item["reports"][label]["cases"]
    key=item["run_ids"]["ordinary"]
    base="/api/workspace/"+key
    r=c.get(base,auth=reader)
    assert r.status_code==200
    cases=[x for x in r.json()["investigations"] if x["origin"]=="manual"]
    assert len(cases)==1
    case=cases[0]
    assert case["version"]==expected and case["decision"]["status"]=="deferred"
    assert case["evidence_requests"][0]["resolved"] is True
    history=c.get(f"/api/runs/{key}/history",auth=reader).json()
    assert len(history)==expected
    if append:
        path=base+"/"+case["id"]+"/notes"
        body={"expected_version":expected-1,"kind":"comment","text":"Synthetic stale rollback edit"}
        assert c.post(path,auth=writer,json=body).status_code==409
        body["expected_version"]=expected
        assert c.post(path,auth=reader,json=body).status_code==403
        assert c.post(path,auth=other,json=body).status_code==404
        body["text"]="Synthetic rollback rehearsal continuation"
        response=c.post(path,auth=writer,json=body)
        assert response.status_code==200 and response.json()["version"]==expected+1
        after=c.get(f"/api/runs/{key}/history",auth=reader).json()
        assert len(after)==expected+1 and after[:expected]==history
        history=after
    # Hash history and immutable review identity; never print private rows.
    import hashlib
    print(json.dumps({"events":len(history),"pr_review":item["id"],
        "history_sha256":hashlib.sha256(json.dumps(history,sort_keys=True).encode()).hexdigest(),
        "cross_scope_denied":True,"receipt_views_verified":True}))
"""


def probe(payload, db, events, *, append=False):
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL")}
    env.update(AUDIT_DB=str(db.absolute()), PENGUIN_AUTH="accounts")
    raw = subprocess.check_output([sys.executable, "-I", "-B", "-c", PROBE, str(payload.absolute()),
                                   str(events), "yes" if append else "no"],
                                  cwd=payload, env=env, stderr=subprocess.DEVNULL, timeout=90)
    require(len(raw) <= 4096, "Deployment probe output exceeds budget")
    result = json.loads(raw)
    require(result["events"] == events + int(append) and result["cross_scope_denied"] is True
            and result["receipt_views_verified"] is True, "Deployment probe incomplete")
    return result


def rehearse(source, directory, candidate, *, root=ROOT, previous=PREVIOUS):
    require(candidate != previous and SHA.fullmatch(candidate) and SHA.fullmatch(previous),
            "Distinct exact trusted release revisions required")
    directory = Path(directory)
    directory.mkdir(mode=0o700)
    original = file_identity(source)
    old, new = directory / "previous-payload", directory / "candidate-payload"
    old_manifest = stage(root, previous, old)
    new_manifest = stage(root, candidate, new)
    verify_stage(old, old_manifest)
    verify_stage(new, new_manifest)
    snapshot = directory / "checkpoint"
    manifest = backup(source, snapshot)
    require(manifest["table_counts"]["events"] == 8, "Accepted collaboration continuation required")
    candidate_db = directory / "candidate.sqlite"
    restore(snapshot, candidate_db)
    candidate_view = probe(new, candidate_db, 8)
    # Preserve candidate-era state; exercise older code against that state,
    # not a destructive restore of an older database.
    post_candidate = directory / "post-candidate-backup"
    backup(candidate_db, post_candidate)
    rollback_db = directory / "rollback.sqlite"
    restore(post_candidate, rollback_db)
    previous_view = probe(old, rollback_db, 8)
    require(previous_view == candidate_view, "Previous service cannot read candidate-era state")
    continued = probe(old, rollback_db, 8, append=True)
    forward = probe(new, rollback_db, 9)
    require(forward == continued and forward["pr_review"] == candidate_view["pr_review"],
            "Candidate cannot read rollback-era continuation")
    require(file_identity(source) == original and verify(snapshot) == manifest,
            "Rehearsal source or checkpoint changed")
    verify_stage(old, old_manifest)
    verify_stage(new, new_manifest)
    return {"status": "verified", "previous_commit": previous, "candidate_commit": candidate,
            "previous_files": len(old_manifest["files"]), "candidate_files": len(new_manifest["files"]),
            "events_before": 8, "events_after": 9, "candidate_view_verified": True,
            "previous_view_verified": True, "forward_view_verified": True,
            "source_unchanged": True, "checkpoint_unchanged": True,
            "cross_scope_denied": True, "receipt_views_verified": True,
            "mode": "isolated_packaged_python_test_client", "production_approved": False,
            "docker_build_verified": False, "service_cutover_performed": False,
            "previous_payload": old_manifest, "candidate_payload": new_manifest}
