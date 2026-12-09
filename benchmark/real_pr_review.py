"""Exercise a real admitted PR on disposable workspace copies, not the original.

Only for a quiescent, initially unreviewed admission in a dedicated workspace.
No genuine reviewer decisions, source export, network, inference, or scan.
All authored rehearsal events are explicitly labeled and remain on copies.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
from unittest.mock import patch

from app.workspace_recovery import backup,restore,verify,file_identity,private_dir
from benchmark.verify_private_pr import verify_admission
from benchmark.release_rehearsal import ROOT


def require(ok,message):
    if not ok:
        raise ValueError(message)


def drill(job,source,repo,number,head,review_id,*,consent=False):
    require(consent is True,"Explicit disposable review consent required")
    source=Path(source).absolute()
    initial=verify_admission(job,source,repo,number,head,review_id)
    counts=initial["workspace_table_counts"]
    require(initial["human_events"]==0 and counts["events"]==counts["users"]==counts["scopes"]==0
            and counts["reports"]==2 and counts["pr_reviews"]==1 and counts["product_reviews"]==2,
            "Expected dedicated unreviewed PR workspace")
    require(initial["reports"]["ordinary"]["cases"]>0,"Ordinary scanner case required")
    identity=file_identity(source)
    out=Path(tempfile.mkdtemp(prefix="penguin-real-pr-review-",dir=private_dir(source.parent)))
    first=out/"initial-backup"
    manifest=backup(source,first)
    require(verify(first)==manifest,"Initial checkpoint verification failed")
    working=out/"working.sqlite"
    restore(first,working)
    sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
    import store
    from accounts import provision
    from server import app
    from fastapi.testclient import TestClient
    reader=("rehearsal-reader",secrets.token_urlsafe(32))
    writer=("rehearsal-reviewer",secrets.token_urlsafe(32))
    other=("rehearsal-other",secrets.token_urlsafe(32))
    key=initial["reports"]["ordinary"]["run_id"]
    restricted=initial["reports"]["restricted"]["run_id"]
    endpoint="/api/workspace/pr-reviews/"+review_id
    base="/api/workspace/"+key
    env={"PENGUIN_AUTH":"accounts","REVIEW_SOURCE_CHECKOUTS":"{}","REVIEW_ENGINE_PUBLISHERS":""}
    def view(client):
        r=client.get(base,auth=reader)
        require(r.status_code==200,"Workspace read failed")
        return {item["id"]:item for item in r.json()["investigations"]}
    def access(client):
        require(client.get(endpoint).status_code==401
                and client.get(endpoint,auth=other).status_code==404
                and client.get(endpoint+"/currentness",auth=other).status_code==404
                and client.get(base,auth=other).status_code==404
                and client.get("/api/workspace/"+restricted,auth=other).status_code==404,
                "Repository isolation failed")
        require(client.get(endpoint,auth=reader).status_code==200,"PR dossier unavailable")
        history=client.get(endpoint+"/currentness",auth=reader)
        require(history.status_code==200 and history.json()["total"]==initial["historical_currentness_receipts"],
                "Currentness view differs")
        for label,run in (("ordinary",key),("restricted",restricted)):
            r=client.get("/api/workspace/"+run+"/product-reviews",auth=reader)
            require(r.status_code==200 and r.json()["total"]==1
                    and len(r.json()["items"][0]["cases"])==initial["reports"][label]["cases"],
                    "Review receipt view differs")
    def write(client,path,fields,version):
        r=client.post(path,auth=writer,json=dict(fields,expected_version=version))
        require(r.status_code==200 and r.json()["version"]==version+1,"Review rehearsal write failed")
    with patch.object(store,"DB",working),patch.dict(os.environ,env):
        provision(reader[0],"viewer",reader[1],[repo])
        provision(writer[0],"reviewer",writer[1],[repo])
        unrelated="rehearsal/unrelated"
        require(repo!=unrelated,"Unrelated repository scope required")
        provision(other[0],"reviewer",other[1],[unrelated])
        with TestClient(app,base_url="http://localhost") as client:
            access(client)
            before=view(client)
            require(len(before)==initial["reports"]["ordinary"]["cases"]
                    and all(i["origin"]=="scanner" and i["version"]==0 for i in before.values()),
                    "Unexpected initial scanner cases")
            fid=sorted(before)[0]
            case=base+"/"+fid
            note=case+"/notes"
            body={"expected_version":0,"kind":"comment","text":"REHEARSAL ONLY: access test"}
            require(client.post(note,auth=reader,json=body).status_code==403
                    and client.post(note,auth=other,json=body).status_code==404,
                    "Unauthorized write accepted")
            write(client,case+"/assignment",{"owner":writer[0]},0)
            write(client,case+"/status",{"status":"investigating"},1)
            write(client,note,{"kind":"evidence_request","text":"REHEARSAL ONLY: request workflow check"},2)
            write(client,case+"/evidence-response",{"request_version":3,
                  "text":"REHEARSAL ONLY: response mechanics checked; no evidence verdict"},3)
            history=client.get("/api/runs/"+key+"/history",auth=reader).json()
            checkpoint_view=view(client)
            item=checkpoint_view[fid]
            require(len(history)==4 and item["version"]==4 and item["status"]=="investigating"
                    and item["evidence_requests"][0]["resolved"] is True
                    and item.get("decision")==before[fid].get("decision"),"Rehearsal history differs")
    checkpoint=out/"review-backup"
    checkpoint_manifest=backup(working,checkpoint)
    require(checkpoint_manifest["table_counts"]["events"]==4 and verify(checkpoint)==checkpoint_manifest,
            "Review checkpoint invalid")
    restored=out/"restored.sqlite"
    restore(checkpoint,restored)
    with patch.object(store,"DB",restored),patch.dict(os.environ,env):
        with TestClient(app,base_url="http://localhost") as client:
            access(client)
            require(view(client)==checkpoint_view
                    and client.get("/api/runs/"+key+"/history",auth=reader).json()==history,
                    "Restored case history differs")
            require(client.post(note,auth=writer,json=dict(body,expected_version=3)).status_code==409,
                    "Stale edit accepted after restore")
            write(client,note,{"kind":"comment","text":"REHEARSAL ONLY: recovery continuation"},4)
            after=view(client)
            final=client.get("/api/runs/"+key+"/history",auth=reader).json()
            require(len(final)==5 and final[:4]==history and after[fid]["version"]==5
                    and after[fid]["status"]=="investigating"
                    and after[fid].get("decision")==before[fid].get("decision")
                    and set(after)==set(before)
                    and all(after[k]==before[k] for k in before if k!=fid),
                    "Case isolation or continuation failed")
    audited=verify_admission(job,restored,repo,number,head,review_id)
    require(audited["human_events"]==5 and audited["reports"]==initial["reports"],
            "Restored evidence differs")
    require(file_identity(source)==identity and verify(first)==manifest
            and verify(checkpoint)==checkpoint_manifest,"Original or checkpoint changed")
    return {"schema":"appsec.real-pr-review-rehearsal.v1","status":"verified",
            "workspace_review_id":review_id,"output":str(out),"scanner_cases":len(before),
            "cases_exercised":1,"other_cases_unchanged":len(before)-1,
            "events_before":4,"events_after":5,"original_human_events":0,
            "source_unchanged":True,"checkpoints_unchanged":True,"receipt_views_verified":True,
            "cross_scope_denied":True,"viewer_write_denied":True,"stale_edit_rejected":True,
            "actual_human_decisions_recorded":0,"new_scanner_invocations":0,
            "external_writes":0,"model_requests":0,"production_approved":False,
            "mode":"disposable_real_report_in_process_api"}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--job",type=Path,required=True)
    p.add_argument("--database",type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--number",type=int,required=True)
    p.add_argument("--head",required=True)
    p.add_argument("--review-id",required=True)
    p.add_argument("--authorize-disposable-review",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    try:
        r=drill(a.job,a.database,a.repo,a.number,a.head,a.review_id,
                consent=a.authorize_disposable_review)
    except Exception as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="verified" else 2


if __name__=="__main__":
    raise SystemExit(main())
