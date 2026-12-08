"""Import a pinned official CVE List V5 baseline into a new B1 snapshot.

The archive remains on disk. Only bounded individual records enter memory.
No archive extraction to arbitrary paths, target scans, inference or network lookup.
"""
import argparse
from collections import Counter
from contextlib import closing, contextmanager
from datetime import datetime,timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile
import zipfile
from .vulnerability_catalog import Catalog,CVE,canonical,digest,require

BASELINE_URL="https://github.com/CVEProject/cvelistV5/releases/download/cve_2026-12-08_2100Z/2026-12-08_all_CVEs_at_midnight.zip.zip"
BASELINE_SHA="16ea7d4824a018194ae94c86c4fa562a30382adc31c0e7a183e56c15e4bc972d"
BASELINE_SIZE=688459570
BASELINE_VERSION="2026-12-08T00:00:00Z"
B1_SNAPSHOT="33d06b22706ddcc2cc76bc268f31e6dba9973e70fbb93d5704af4ecbbd81a4f2"
MAX_RECORD=8*1024*1024
MAX_INNER=2*1024**3
MAX_EXPANDED=16*1024**3
MAX_RECORDS=1000000
STATES={"PUBLISHED","REJECTED","RESERVED"}


def file_digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def txt(value,limit=32768):
    return value[:limit] if isinstance(value,str) else ""


def descriptions(container):
    rows=container.get("descriptions",[])
    if not isinstance(rows,list):
        return ""
    return next((txt(d.get("value")) for d in rows if isinstance(d,dict)
                 and str(d.get("lang","")).lower().startswith("en") and d.get("value")),"")


def project(raw,expected):
    require(len(raw)<=MAX_RECORD,"CVE record too large")
    doc=json.loads(raw)
    require(doc.get("dataType")=="CVE_RECORD" and str(doc.get("dataVersion","")).startswith("5."),
            "Unsupported CVE record schema")
    meta=doc["cveMetadata"]
    ident=meta["cveId"]
    require(ident==expected and re.fullmatch(CVE,ident) is not None,"CVE identity mismatch")
    state=meta["state"]
    require(state in STATES,"Unknown CVE record state")
    containers=doc.get("containers",{})
    cna=containers.get("cna",{})
    require(isinstance(cna,dict))
    adp=containers.get("adp",[])
    require(isinstance(adp,list) and len(adp)<=128)
    cwes=set()
    metrics=[]
    for container in [cna,*adp]:
        require(isinstance(container,dict))
        provider=container.get("providerMetadata",{})
        source={"org_id":txt(provider.get("orgId"),128),"short_name":txt(provider.get("shortName"),128)}
        for problem in container.get("problemTypes",[]):
            for d in problem.get("descriptions",[]):
                value=d.get("cweId")
                if isinstance(value,str) and re.fullmatch(r"CWE-[1-9][0-9]{0,7}",value):
                    cwes.add(value)
        for metric in container.get("metrics",[]):
            for k in ("cvssV4_0","cvssV3_1","cvssV3_0","cvssV2_0"):
                data=metric.get(k)
                if not isinstance(data,dict):
                    continue
                score=data.get("baseScore")
                vector=data.get("vectorString")
                if type(score) in (int,float) and 0<=score<=10 and isinstance(vector,str):
                    metrics.append({"source":source,"version":txt(data.get("version"),16),
                                    "base_score":score,"vector":txt(vector,512)})
    # Keep the original archive as canonical source for full affected ranges.
    affected=[]
    for p in cna.get("affected",[])[:128]:
        affected.append({"vendor":txt(p.get("vendor"),256),"product":txt(p.get("product"),512),
                         "package":txt(p.get("packageName"),512),"collection":txt(p.get("collectionURL"),512)})
    description=descriptions(cna)
    if state=="REJECTED":
        reasons=cna.get("rejectedReasons",[])
        description=next((txt(r.get("value")) for r in reasons if isinstance(r,dict) and r.get("value")),"")
    return {"id":ident,"title":txt(cna.get("title"),1024) or ident,
            "description":description,"status":state,"published":txt(meta.get("datePublished"),64),
            "modified":txt(meta.get("dateUpdated"),64),"cwe_ids":sorted(cwes),
            "cvss":metrics[:128],"affected_products_summary":affected,
            "record_sha256":digest(raw),"data_version":doc["dataVersion"],
            "applicability":"not_assessed"}


@contextmanager
def archive_records(path):
    # Some releases use a .zip.zip name; accept either direct ZIP or one nested ZIP.
    with zipfile.ZipFile(path) as outer:
        items=[x for x in outer.infolist() if not x.is_dir()]
        if len(items)==1 and items[0].filename.lower().endswith(".zip"):
            require(items[0].file_size<=MAX_INNER,"Nested archive too large")
            with tempfile.TemporaryDirectory(prefix="cve-inner-",dir=Path(path).parent) as tmp:
                inner=Path(tmp)/"records.zip"
                with outer.open(items[0]) as src,inner.open("wb") as dest:
                    shutil.copyfileobj(src,dest,1024*1024)
                with zipfile.ZipFile(inner) as z:
                    yield z
        else:
            yield outer


def iter_records(z):
    infos=[]
    total=0
    names=set()
    for item in z.infolist():
        if item.is_dir():
            continue
        name=item.filename.rsplit("/",1)[-1]
        if not re.fullmatch(CVE+r"\.json",name):
            # Baseline may include release/readme or delta metadata, not CVE records.
            require(not name.upper().startswith("CVE-") or not name.endswith(".json"),
                    "Unexpected CVE member name")
            continue
        ident=name[:-5]
        require(ident not in names and 0<item.file_size<=MAX_RECORD,"Duplicate or oversized CVE member")
        names.add(ident)
        total+=item.file_size
        require(len(names)<=MAX_RECORDS and total<=MAX_EXPANDED,"CVE archive exceeds bounds")
        infos.append((ident,item))
    require(infos,"No CVE records")
    for ident,item in infos:
        with z.open(item) as f:
            raw=f.read(MAX_RECORD+1)
        yield project(raw,ident)


def import_archive(previous,archive,output,*,expected_sha=BASELINE_SHA,minimum=400000,expected_snapshot=B1_SNAPSHOT):
    previous,archive,output=map(Path,(previous,archive,output))
    require(not output.exists() and not output.is_symlink(),"New output required")
    require(archive.is_file() and not archive.is_symlink() and file_digest(archive)==expected_sha,
            "Archive digest mismatch")
    old=Catalog(previous)
    prior=old.sources()
    require(prior["snapshot"]==expected_snapshot,"Previous catalog mismatch")
    require(all(s["name"]!="cve-list" for s in prior["sources"]),"Snapshot already has CVE mirror")
    counts=Counter()
    try:
        with closing(old.connect()) as src,closing(sqlite3.connect(output)) as db:
            src.backup(db)
            with db,archive_records(archive) as z:
                batch=[]
                for row in iter_records(z):
                    state=row["status"]
                    counts[state]+=1
                    # Keep nonpublished entries in distinct kind, so normal advisory
                    # search cannot present a rejected record as a vulnerability.
                    kind="advisories" if state=="PUBLISHED" else "cve_records"
                    batch.append((kind,row["id"],"cve-list",row["title"],canonical(row)))
                    if len(batch)==1000:
                        db.executemany("INSERT INTO entries VALUES(?,?,?,?,?)",batch)
                        batch.clear()
                    if sum(counts.values())%50000==0:
                        print("CVE records imported:",sum(counts.values()),flush=True)
                db.executemany("INSERT INTO entries VALUES(?,?,?,?,?)",batch)
                total=sum(counts.values())
                require(total>=minimum and counts["PUBLISHED"]>=minimum*0.8,"Unexpectedly incomplete CVE baseline")
                source={"name":"cve-list","kind":"advisories","url":BASELINE_URL,
                        "version":BASELINE_VERSION,"sha256":expected_sha,"count":total,
                        "state_counts":dict(counts),"retrieved_at":datetime.now(timezone.utc).isoformat()}
                sources=sorted([*prior["sources"],source],key=lambda x:x["name"])
                snapshot=digest(canonical(sources).encode())
                db.execute("INSERT INTO sources VALUES(?,?)",("cve-list",canonical(source)))
                db.execute("UPDATE metadata SET snapshot=?",(snapshot,))
                require(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok")
                actual=db.execute("SELECT count(*) FROM entries WHERE source='cve-list'").fetchone()[0]
                require(actual==total,"Mirror count mismatch")
    except BaseException:
        output.unlink(missing_ok=True)
        raise
    return {"schema":"appsec.cve-mirror.v1","snapshot":snapshot,"previous_snapshot":prior["snapshot"],
            "source":source,"total_records":total,"published":counts["PUBLISHED"],
            "nonpublished":total-counts["PUBLISHED"],"database_bytes":output.stat().st_size,
            "limitations":["daily_baseline_not_live","published_cve_records_not_all_world_vulnerabilities",
                "affected_products_summary_not_version_matching","cve_metrics_not_complete_nvd_enrichment"]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("previous",type=Path)
    p.add_argument("archive",type=Path)
    p.add_argument("output",type=Path)
    a=p.parse_args()
    require(a.archive.stat().st_size==BASELINE_SIZE,"Baseline size mismatch")
    result=import_archive(a.previous,a.archive,a.output)
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()
