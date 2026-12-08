"""Read-only public catalog and authorized finding intelligence endpoints."""
import os
import sqlite3
from pathlib import Path
from fastapi import APIRouter,HTTPException,Query
from store import read
from vulnerability_catalog import Catalog,KINDS
from vulnerability_metadata import summarize
from role_tool_inventory import inventory

router=APIRouter()


def named():
    if os.getenv("PENGUIN_AUTH","tunnel")!="accounts":
        raise HTTPException(403,"Named accounts required")


def catalog():
    named()
    return Catalog(Path(os.getenv("PENGUIN_CATALOG_DB","/state/catalog.sqlite")))


def access(callback):
    try:
        return callback()
    except (OSError,sqlite3.Error,TypeError,ValueError,KeyError,IndexError):
        raise HTTPException(503,"Catalog snapshot unavailable or invalid") from None


@router.get("/api/catalog/sources")
def sources():
    c=catalog()
    return access(c.sources)


@router.get("/api/catalog/{kind}")
def search(kind:str,q:str=Query("",max_length=128),limit:int=Query(50,ge=1,le=100),
           offset:int=Query(0,ge=0,le=1000000)):
    if kind not in KINDS:
        raise HTTPException(404,"Unknown catalog")
    c=catalog()
    return access(lambda:c.query(kind,q,limit,offset))


@router.get("/api/catalog/{kind}/{identity}/related")
def related(kind:str,identity:str,limit:int=Query(50,ge=1,le=100),offset:int=Query(0,ge=0,le=1000000)):
    if kind not in ("osv","attack_patterns","certfr") or len(identity)>160:
        raise HTTPException(404,"Unknown catalog relation")
    c=catalog()
    return access(lambda:c.related(kind,identity,limit,offset))


@router.get("/api/catalog/{kind}/{identity}")
def lookup(kind:str,identity:str):
    if kind not in KINDS or len(identity)>160:
        raise HTTPException(404,"Unknown catalog entry")
    c=catalog()
    return access(lambda:c.query(kind,exact=identity))


@router.get("/api/agents/tools")
def tools():
    named()
    return inventory()


@router.get("/api/runs/{key}/findings/{fid}/intelligence")
def intelligence(key:str,fid:str):
    named()
    try:
        report=read(key)
        finding=next(r for r in report["reviews"] if r["id"]==fid)
    except (KeyError,StopIteration):
        raise HTTPException(404,"Unknown finding") from None
    meta=summarize(finding["evidence"])
    result={"repo":report["repo"],"commit":report["commit"],"finding":fid,
            "scanner_metadata":meta,"review_required":True,"catalog_matches":[],
            "applicability":"not_assessed"}
    if not meta:
        result["status"]="no_explicit_taxonomy_metadata"
        return result
    c=catalog()
    def retrieve():
        source=c.sources()
        for kind,ids in (("weaknesses",meta["cwe_ids"]),("advisories",meta["cve_ids"]),
                         ("kev",meta["cve_ids"]),("epss",meta["cve_ids"]),
                         ("osv",meta["advisory_ids"]+meta["cve_ids"])):
            for ident in ids[:32]:
                r=c.query(kind,exact=ident)
                if r["snapshot"]!=source["snapshot"]:
                    raise ValueError("Snapshot changed during read")
                result["catalog_matches"].append({"kind":kind,"id":ident,"status":r["status"],"items":r["items"]})
        for kind,ids in (("attack_patterns",meta["cwe_ids"]),("osv",meta["cve_ids"]),("certfr",meta["cve_ids"])):
            for ident in ids[:32]:
                r=c.related(kind,ident,limit=10)
                if r["snapshot"]!=source["snapshot"]:
                    raise ValueError("Snapshot changed during read")
                result["catalog_matches"].append({"kind":kind,"id":ident,"relationship":"source_reported",
                    "status":r["status"],"total":r["total"],"items":r["items"]})
        result["snapshot"]=source["snapshot"]
        result["status"]="catalog_lookup_not_applicability"
        return result
    return access(retrieve)

@router.get("/api/runs/{key}/dependencies")
def dependencies(key:str,kind:str="components",q:str=Query("",max_length=128),
                 limit:int=Query(50,ge=1,le=100),offset:int=Query(0,ge=0,le=10000)):
    named()
    if kind not in ("components","vulnerabilities","candidate_links"):
        raise HTTPException(400,"Unknown dependency view")
    try:
        report=read(key)
    except KeyError:
        raise HTTPException(404,"Unknown scan") from None
    data=report.get("dependency_inventory")
    if data is None:
        return {"repo":report["repo"],"commit":report["commit"],"status":"not_published",
                "kind":kind,"total":0,"items":[],"applicability":"not_assessed"}
    rows=data[kind]
    if q:
        term=q.casefold()
        def searchable(row):
            if kind=="components":
                return " ".join(row[k] for k in ("name","version","purl"))
            if kind=="vulnerabilities":
                return " ".join((row["vulnerability_id"],row["package"]["name"],row["package"]["purl"],row["target"]))
            return row["vulnerability_ref"]+" "+row["component_ref"]
        rows=[r for r in rows if term in searchable(r).casefold()]
    return {"repo":report["repo"],"commit":report["commit"],"status":"published",
            "artifacts":data["artifacts"],"sbom_spec_version":data["sbom_spec_version"],
            "kind":kind,"total":len(rows),"items":rows[offset:offset+limit],
            "limit":limit,"offset":offset,"applicability":"not_assessed","review_required":True}
