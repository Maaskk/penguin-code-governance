"""Bounded one-hop, source-declared OSV alias selection for the R3 worker.

Index entries are retrieval hints, never identity evidence. The original
scanner candidate and exact records are retained; no inferred CPE mapping.
"""
from collections import Counter
import re

CVE=re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
IDENT=re.compile(r"[A-Za-z0-9:_.-]{1,160}")
KINDS=("advisories","cve_records","osv")
MAX_RECORDS=100
MAX_RECORD_BYTES=1024*1024
MAX_BATCH_BYTES=3*1024*1024


class SelectionBudget(ValueError):
    pass


def require(ok,message):
    if not ok:
        raise ValueError(message)


def select(batch,ident):
    require(isinstance(ident,str) and IDENT.fullmatch(ident),"Invalid advisory identity")
    db=batch.session.db
    exact=db.execute("SELECT kind,id,source,length(CAST(body AS BLOB)) FROM entries "
                     "WHERE kind IN (?,?,?) AND id=? ORDER BY kind,id,source LIMIT 101",
                     (*KINDS,ident)).fetchall()
    index="not_cve"
    aliases=[]
    if CVE.fullmatch(ident):
        index="index_unavailable"
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='catalog_links'").fetchone():
            index="available"
            aliases=db.execute("""SELECT l.kind,l.id,l.source,length(CAST(e.body AS BLOB))
                FROM catalog_links l LEFT JOIN entries e
                    ON e.kind=l.kind AND e.id=l.id AND e.source=l.source
                WHERE l.kind='osv' AND l.target=? ORDER BY l.id,l.source LIMIT 101""",(ident,)).fetchall()
    exact_keys={row[:3] for row in exact}
    linked=[row for row in aliases if row[:3] not in exact_keys]
    if len(exact)>MAX_RECORDS or len(aliases)>MAX_RECORDS or len(exact)+len(linked)>MAX_RECORDS:
        raise SelectionBudget("Selection record budget")
    rejected=Counter()
    descriptors=[]
    for row in exact+linked:
        kind,rid,source,size=row
        require(kind in KINDS and isinstance(rid,str) and IDENT.fullmatch(rid)
                and isinstance(source,str) and 0<len(source)<=256,"Invalid record descriptor")
        if size is None and row[:3] not in exact_keys:
            rejected["dangling_index"]+=1
            continue
        require(type(size) is int and size>0,"Invalid record byte count")
        if size>MAX_RECORD_BYTES:
            raise SelectionBudget("Selection record byte budget")
        descriptors.append(row)
    if sum(row[3] for row in descriptors)>MAX_BATCH_BYTES:
        raise SelectionBudget("Selection batch byte budget")
    selectors=[dict(kind=k,id=i,source=s) for k,i,s,_ in descriptors]
    records=batch.records(selectors)
    require(len(records)==len(selectors),"Catalog record inventory differs")
    direct=[]; accepted=[]
    for row,selector in zip(records,selectors):
        require(all(row[k]==selector[k] for k in ("kind","id","source"))
                and isinstance(row["record"],dict) and row["record"].get("id")==selector["id"]
                and not row["record"].get("missing_from_snapshot"),"Catalog identity differs")
        if (selector["kind"],selector["id"],selector["source"]) in exact_keys:
            direct.append(row)
            continue
        declared=row["record"].get("aliases")
        if not (isinstance(declared,list) and len(declared)<=100
                and all(isinstance(x,str) and len(x)<=160 for x in declared) and ident in declared):
            rejected["index_not_confirmed_by_record"]+=1
            continue
        cves={x for x in declared if CVE.fullmatch(x)}
        if CVE.fullmatch(row["id"]):
            cves.add(row["id"])
        if cves!={ident}:
            rejected["ambiguous_cve_identity"]+=1
            continue
        if row["format"]!="osv":
            rejected["unsupported_osv_projection"]+=1
            continue
        accepted.append(row)
    return direct+accepted,{"mode":"source_declared_osv_aliases_v1","index_status":index,
                            "exact_records":len(direct),"alias_candidates":len(linked),
                            "accepted_alias_records":len(accepted),"rejected_alias_records":dict(rejected)}
