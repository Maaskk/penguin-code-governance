"""Recover an entire synthetic human-review lifecycle on disposable copies.

No scans, inference, network requests or writes to the archived source.
Exercise the real workspace API and SQLite backup, not fabricated event rows.
"""
import os
from pathlib import Path
import sys
from unittest.mock import patch

from app.workspace_recovery import backup,restore,verify,file_identity

ROOT=Path(__file__).resolve().parents[1]
REPO="synthetic/operational-fixture"
PASSWORD="disposable-pr-acceptance-password"
TOKEN="f16e42d4-aee0-46df-b158-4a7da46fcba0"


def require(ok,message):
    if not ok:
        raise ValueError(message)


def drill(source,folder):
    folder=Path(folder)
    folder.mkdir(mode=0o700)
    original=file_identity(source)
    initial=folder/"initial-backup"
    backup(source,initial)
    working=folder/"working.sqlite"
    restore(initial,working)
    sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
    import store
    from accounts import provision
    from server import app
    from fastapi.testclient import TestClient
    reader=("reader",PASSWORD)
    writer=("recovery-reviewer",PASSWORD)
    other=("other",PASSWORD)
    body={"title":"Synthetic recovery investigation","description":"Authored fixture review history",
          "proposed_severity":"warning"}
    headers={"Idempotency-Key":TOKEN}
    with patch.object(store,"DB",working),patch.dict(os.environ,PENGUIN_AUTH="accounts"):
        provision(writer[0],"reviewer",PASSWORD,[REPO])
        with TestClient(app,base_url="http://localhost") as c:
            r=c.get("/api/workspace/pr-reviews/list",auth=reader)
            require(r.status_code==200 and r.json()["total"]==1,"Recovery source PR unavailable")
            key=r.json()["items"][0]["run_ids"]["ordinary"]
            base="/api/workspace/"+key
            created=c.post(base+"/reports",auth=writer,json=body,headers=headers)
            require(created.status_code==201,"Manual investigation creation failed")
            fid=created.json()["id"]
            case=base+"/"+fid
            def post(path,fields,version):
                result=c.post(path,auth=writer,json=dict(fields,expected_version=version))
                require(result.status_code==200 and result.json()["version"]==version+1,
                        "Synthetic review lifecycle failed")
            post(case+"/assignment",{"owner":writer[0]},1)
            post(case+"/status",{"status":"investigating"},2)
            post(case+"/notes",{"kind":"comment","text":"Review the authored fixture"},3)
            post(case+"/notes",{"kind":"evidence_request","text":"Verify the synthetic evidence"},4)
            post(case+"/evidence-response",{"request_version":5,"text":"Fixture evidence reviewed"},5)
            decision=f"/api/runs/{key}/findings/{fid}/decision"
            post(decision,{"status":"deferred","priority":"warning","reason":"Human fixture decision"},6)
            inbox=c.get(base,auth=reader).json()
            before=next(i for i in inbox["investigations"] if i["id"]==fid)
            require(before["version"]==7 and before["status"]=="reviewed"
                    and before["decision"]["status"]=="deferred"
                    and len(before["history"])==7 and before["evidence_requests"][0]["resolved"],
                    "Expected fixture history missing")
            history=c.get(f"/api/runs/{key}/history",auth=reader).json()
            require(len(history)==7,"Unexpected initial event count")
    checkpoint=folder/"review-backup"
    manifest=backup(working,checkpoint)
    require(verify(checkpoint)==manifest and manifest["table_counts"]["events"]==7,
            "Review backup invalid")
    restored=folder/"restored.sqlite"
    restore(checkpoint,restored)
    with patch.object(store,"DB",restored),patch.dict(os.environ,PENGUIN_AUTH="accounts"):
        with TestClient(app,base_url="http://localhost") as c:
            inbox=c.get(base,auth=reader)
            require(inbox.status_code==200,"Restored account unavailable")
            after=next(i for i in inbox.json()["investigations"] if i["id"]==fid)
            require(after==before and c.get(f"/api/runs/{key}/history",auth=reader).json()==history,
                    "Restored human history changed")
            replay=c.post(base+"/reports",auth=writer,json=body,headers=headers)
            require(replay.status_code==201 and replay.json()==created.json(),
                    "Restored submission idempotency lost")
            require(c.post(base+"/reports",auth=writer,json=dict(body,title="Different fixture"),
                           headers=headers).status_code==409,"Submission conflict not preserved")
            payload={"expected_version":6,"kind":"comment","text":"Stale edit"}
            require(c.post(case+"/notes",auth=writer,json=payload).status_code==409,
                    "Restored stale edit accepted")
            payload["expected_version"]=7
            require(c.post(case+"/notes",auth=reader,json=payload).status_code==403
                    and c.post(case+"/notes",auth=other,json=payload).status_code==404,
                    "Restored authorization changed")
            payload["text"]="Post-recovery continuation"
            r=c.post(case+"/notes",auth=writer,json=payload)
            require(r.status_code==200 and r.json()["version"]==8,
                    "Restored review cannot continue")
            final=c.get(f"/api/runs/{key}/history",auth=reader).json()
            require(len(final)==8 and final[:7]==history,"Post-recovery history differs")
    require(file_identity(source)==original,"Archived source changed")
    require(verify(checkpoint)==manifest,"Recovery checkpoint changed after continuation")
    return {"status":"verified","events_before":7,"events_after":8,
            "decision_preserved":True,"evidence_request_preserved":True,
            "submission_replay_verified":True,"stale_edit_rejected":True,
            "cross_scope_denied":True,"viewer_write_denied":True,
            "source_unchanged":True,"checkpoint_unchanged":True,
            "production_approved":False,"mode":"synthetic_in_process_api"}
