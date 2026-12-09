"""Repository-scoped read-only index of trusted-local PR admissions."""
import json
import re
from fastapi import APIRouter,HTTPException,Query
from store import database,scope_clause
from pr_store import table

router=APIRouter()


def filters(repo=None,number=None,ident=None):
    clause,params=scope_clause()
    sql="ordinary_run IN (SELECT id FROM reports WHERE "+clause+") AND restricted_run IN (SELECT id FROM reports WHERE "+clause+")"
    args=(*params,*params)
    if repo is not None:
        sql+=" AND repo=?";args+=(repo,)
    if number is not None:
        sql+=" AND number=?";args+=(number,)
    if ident is not None:
        sql+=" AND id=?";args+=(ident,)
    return sql,args


@router.get("/api/workspace/pr-reviews/list")
def list_prs(repo:str|None=Query(None,max_length=200),number:int|None=Query(None,ge=1),
             limit:int=Query(25,ge=1,le=100),offset:int=Query(0,ge=0,le=1000000)):
    with database() as db:
        table(db);db.execute("BEGIN")
        clause,args=filters(repo,number)
        total=db.execute("SELECT count(*) FROM pr_reviews WHERE "+clause,args).fetchone()[0]
        rows=db.execute("SELECT body,recorded_at FROM pr_reviews WHERE "+clause+
                        " ORDER BY rowid DESC LIMIT ? OFFSET ?",(*args,limit,offset))
        items=[dict(json.loads(raw),recorded_at=recorded) for raw,recorded in rows]
    return {"items":items,"total":total,"limit":limit,"offset":offset,"currentness":"historical_local_admission"}


@router.get("/api/workspace/pr-reviews/{ident}")
def get_pr(ident:str):
    if not re.fullmatch(r"[0-9a-f]{64}",ident):
        raise HTTPException(404,"Unknown PR review")
    with database() as db:
        table(db);db.execute("BEGIN")
        clause,args=filters(ident=ident)
        row=db.execute("SELECT body,recorded_at FROM pr_reviews WHERE "+clause,args).fetchone()
    if not row:
        raise HTTPException(404,"Unknown PR review")
    return dict(json.loads(row[0]),recorded_at=row[1])
