"""Admit real saved receipts through an isolated in-process workspace API.

No scanner, provider, external publication, persistent test users or real
workspace database. The report is deliberately marked scanner incomplete.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy"),str(ROOT)]
from fastapi.testclient import TestClient
from delegation_receipt_schema import verify_delegation,REPO,PIN
from accounts import provision
from server import app
import store


def require(ok,message):
    if not ok:
        raise ValueError(message)


def load_receipt(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size<=131072,"Invalid receipt file")
    envelope=json.loads(path.read_bytes())
    verify_delegation(envelope,repository=REPO,commit=PIN)
    return envelope


def replay(receipts):
    require(1<=len(receipts)<=10,"Receipt count outside acceptance bound")
    require(len({r["sha256"] for r in receipts})==len(receipts),"Duplicate input receipt")
    for r in receipts:
        verify_delegation(r,repository=REPO,commit=PIN)
    password=secrets.token_urlsafe(32)
    with tempfile.TemporaryDirectory(prefix="penguin-admission-") as tmp, \
            patch.object(store,"DB",Path(tmp)/"workspace.sqlite"), \
            patch.dict(os.environ,PENGUIN_AUTH="accounts",REVIEW_ENGINE_PUBLISHERS="fixture-publisher"):
        provision("fixture-publisher","reviewer",password,[REPO])
        provision("fixture-reader","viewer",password,[REPO])
        provision("fixture-outsider","reviewer",password,["other/repo"])
        run=store.publish({"title":"Isolated receipt admission fixture (no scanner run)",
            "repo":REPO,"commit":PIN,"tools":{"scanner":"incomplete"},"findings":[]})
        base="/api/workspace/"+run
        path=base+"/delegations"
        pub=("fixture-publisher",password)
        viewer=("fixture-reader",password)
        with TestClient(app,base_url="http://localhost") as client:
            before=client.get(base,auth=viewer).json()
            for r in receipts:
                require(client.post(path,json=r,auth=viewer).status_code==403,"Viewer published receipt")
                answer=client.post(path,json=r,auth=pub)
                require(answer.status_code==200 and answer.json()=={"digest":r["sha256"]},"Receipt admission failed")
                repeated=client.post(path,json=r,auth=pub)
                require(repeated.status_code==200 and repeated.json()==answer.json(),"Replay failed")
            rows=client.get(path,auth=viewer)
            require(rows.status_code==200,"Receipt list failed")
            listed=rows.json()
            require(len(listed)==len(receipts) and {x["digest"]:x["receipt"] for x in listed}==
                    {x["sha256"]:x for x in receipts},"Readback mismatch")
            require(client.get(path,auth=("fixture-outsider",password)).status_code==404,"Scope leak")
            require(client.get(base,auth=viewer).json()==before,"Workspace review state changed")
            require(client.get(base+"/executions",auth=viewer).json()==[],"Execution records changed")
            require(client.get(base+"/hosted-claims",auth=viewer).json()==[],"Legacy hosted records changed")
    return {"schema":"appsec.delegation-admission-check.v1","status":"passed",
            "repository":REPO,"commit":PIN,"receipts_admitted":len(receipts),
            "local_receipts":sum(r["payload"]["mode"]=="local_policy" for r in receipts),
            "hosted_receipts":sum(r["payload"]["mode"]=="hosted" for r in receipts),
            "recorded_hosted_tokens":sum(r["payload"]["usage"]["total_tokens"] for r in receipts),
            "digests":sorted(r["sha256"] for r in receipts),"idempotent_replays":len(receipts),
            "scope_denials_verified":True,"human_review_unchanged":True,
            "legacy_collections_unchanged":True,"new_hosted_requests":0,"external_publications":0,
            "limitations":["isolated_in_process_api","trusted_publisher_not_attestation",
                           "no_live_workspace_or_frontend_acceptance"]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("receipts",nargs="+",type=Path)
    p.add_argument("--output",type=Path)
    a=p.parse_args()
    result=replay([load_receipt(r) for r in a.receipts])
    if a.output:
        with a.output.open("x") as f:
            json.dump(result,f,indent=2)
            f.write("\n")
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()
