"""Scoped metadata-only A1–A4 result publication; no execution from HTTP."""
import json
import os

from fastapi import APIRouter,HTTPException,Query,Request
from store import database,secret_paths
from workspace import authorized_report,require_reviewer
from product_receipt import validate,visible,encode,MAX_BYTES

router=APIRouter()


def table(db):
    db.execute("""CREATE TABLE IF NOT EXISTS product_reviews (
        run TEXT NOT NULL, digest TEXT NOT NULL, body TEXT NOT NULL, publisher TEXT NOT NULL,
        recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(run,digest))""")


@router.post("/api/workspace/{key}/product-reviews")
async def ingest(key:str,request:Request):
    require_reviewer(request)
    if request.state.username not in os.getenv("REVIEW_ENGINE_PUBLISHERS","").split(","):
        raise HTTPException(403,"Engine publisher access required")
    raw=bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw)>MAX_BYTES:
            raise HTTPException(413,"Product receipt exceeds limit")
    try:
        envelope=json.loads(raw)
    except (ValueError,UnicodeError,RecursionError):
        raise HTTPException(422,"Invalid product receipt")
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        report=authorized_report(db,key)
        try:
            body,cases=validate(envelope,report)
            restricted=secret_paths(report,db)
            for r in body["cases"]:
                if (cases[r["id"]]["paths"]&restricted or cases[r["id"]]["restricted"]) and (
                        r["semantic_status"]=="syntactic_observation" or
                        r.get("dependency_intelligence",{}).get("status","restricted")!="restricted"):
                    raise ValueError("Restricted source evidence")
        except (ValueError,TypeError,KeyError,AttributeError,RecursionError):
            raise HTTPException(422,"Invalid or restricted product receipt")
        table(db)
        db.execute("INSERT OR IGNORE INTO product_reviews(run,digest,body,publisher) VALUES(?,?,?,?)",
                   (key,envelope["sha256"],encode(envelope).decode(),request.state.username))
        return {"digest":envelope["sha256"]}


@router.get("/api/workspace/{key}/product-reviews")
def list_reviews(key:str,limit:int=Query(10,ge=1,le=50),offset:int=Query(0,ge=0,le=1000000)):
    if os.getenv("PENGUIN_AUTH","tunnel")!="accounts":
        raise HTTPException(403,"Named accounts required")
    with database() as db:
        table(db)
        db.execute("BEGIN")
        report=authorized_report(db,key)
        restricted=secret_paths(report,db)
        total=db.execute("SELECT count(*) FROM product_reviews WHERE run=?",(key,)).fetchone()[0]
        items=[]
        for raw,actor,recorded in db.execute(
                "SELECT body,publisher,recorded_at FROM product_reviews WHERE run=? ORDER BY rowid DESC LIMIT ? OFFSET ?",
                (key,limit,offset)):
            row=visible(json.loads(raw),report,restricted)
            items.append(dict(row,publisher=actor,recorded_at=recorded))
        return {"items":items,"total":total,"offset":offset,"limit":limit}
