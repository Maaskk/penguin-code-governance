"""ANSSI CERT-FR public index and explicitly bounded detail enrichment.

Only fixed public endpoints; no repository or finding data transmitted.
Original French text, exact public CVE relations, never an exploitation verdict.
"""
import json
import re
from pathlib import Path
from datetime import datetime
from .vulnerability_catalog import canonical,digest,identifier,CVE,require,string

HOST="https://www.cert.cyber.gouv.fr"
TYPES={"avis":"AVI","alerte":"ALE"}
MAX_INDEX=32*1024*1024
MAX_DETAIL=2*1024*1024
MAX_INDEX_ROWS=100000


def reference(value,kind):
    require(kind in TYPES)
    return identifier(value,r"(?:CERTFR|CERTA)-20[0-9]{2}-"+TYPES[kind]+r"-[0-9]{2,4}")


def url(kind,ident=None,*,detail=False):
    require(kind in TYPES)
    return HOST+"/"+kind+"/"+(reference(ident,kind)+"/" if ident else "")+("json/" if detail or ident is None else "")


def date(value):
    if value is None or value=="" or value=="null":
        return ""
    value=string(value,64)
    datetime.fromisoformat(value.replace("Z","+00:00"))
    return value


def index(raw,kind):
    require(0<len(raw)<=MAX_INDEX)
    doc=json.loads(raw)
    require(isinstance(doc,list) and 0<len(doc)<=MAX_INDEX_ROWS,"Unexpected CERT-FR index")
    rows={}
    for item in doc:
        ident=reference(item["reference"],kind)
        require(ident not in rows,"Duplicate CERT-FR ID")
        title=string(item["title"],4096)
        require(bool(title))
        row={"id":ident,"title":title,"description":"","document_type":kind,
             "language":"fr","publisher":"ANSSI / CERT-FR",
             "modified":date(item.get("last_revision_date")),"url":url(kind,ident),
             "detail_status":"index_only","cve_ids":[],"applicability":"not_assessed"}
        if isinstance(item.get("scada"),bool):
            row["scada"]=item["scada"]
        rows[ident]=row
    return rows


def detail(raw,row):
    require(0<len(raw)<=MAX_DETAIL)
    doc=json.loads(raw)
    require(doc["reference"]==row["id"],"CERT-FR identity mismatch")
    require(isinstance(doc["title"],str) and bool(doc["title"]))
    require(isinstance(doc.get("cves",[]),list),"Invalid CVE list")
    cves=sorted({identifier(x["name"],CVE) for x in doc.get("cves",[])})
    # Keep full original document separately. No external links fetched or executed.
    systems=[]
    for item in doc.get("affected_systems",[]):
        p=item.get("product") or {}
        vendor=p.get("vendor") or {}
        systems.append({"product":string(p.get("name") or "",512),
                        "vendor":string(vendor.get("name") or "",512),
                        "description":string(item.get("description") or "",32768)})
    result=dict(row,title=string(doc["title"],4096),description=string(doc.get("summary") or "",131072),
                cve_ids=cves,detail_status="captured",detail_sha256=digest(raw),
                affected_systems=systems,risks=[string(r["description"],8192) for r in doc.get("risks",[])],
                closed_at=date(doc.get("closed_at")))
    # A closed CERT-FR alert is not a closed local finding.
    return result


def manifest_rows(path,meta):
    """Manifest binds index and each downloaded detail; raw files remain local."""
    path=Path(path)
    m=json.loads(path.read_bytes())
    kind=m["kind"]
    require(kind in TYPES and m["schema"]=="appsec.certfr-capture.v1")
    index_path=path.parent/(kind+"-index.json")
    raw=index_path.read_bytes()
    require(digest(raw)==m["index_sha256"],"CERT-FR index digest mismatch")
    rows=index(raw,kind)
    selected=m["selected"]
    require(isinstance(selected,list) and len(selected)==len(set(selected)) and set(selected)<=set(rows))
    captures=m["captured"]
    failures=m["failed"]
    require(isinstance(captures,dict) and isinstance(failures,dict) and
            not set(captures)&set(failures) and set(captures)|set(failures)==set(selected))
    meta.update(version=m["retrieved_at"],index_sha256=m["index_sha256"],detail_selected=len(selected),
                detail_captured=len(captures),detail_failed=len(failures),detail_scope="bounded_recent",
                index_scope="official_index_response",publisher="ANSSI / CERT-FR")
    if len(selected)==len(rows):
        meta["detail_scope"]="entire_captured_index"
    for ident,row in sorted(rows.items()):
        if ident in captures:
            raw=(path.parent/(ident+".json")).read_bytes()
            require(digest(raw)==captures[ident],"CERT-FR detail digest mismatch")
            row=detail(raw,row)
        elif ident in failures:
            row=dict(row,detail_status="fetch_failed")
        yield "certfr",row
