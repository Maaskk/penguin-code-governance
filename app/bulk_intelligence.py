"""Bulk public intelligence, source-attributed and refreshable immutable snapshots."""
import csv
import gzip
import hashlib
import io
import json
import math
import re
import sqlite3
import zipfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import xml.etree.ElementTree as ET
from .vulnerability_catalog import Catalog, CVE, CWE, canonical, digest, require, identifier, text
from .cve_mirror import file_digest

MAX_RECORD=16*1024*1024
MAX_EXPANDED=24*1024**3
MAX_ROWS=2000000
NVD="https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-"
EPSS="https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
CAPEC="https://capec.mitre.org/data/archive/capec_latest.zip"
OSV="https://storage.googleapis.com/osv-vulnerabilities/all.zip"
ID=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,159}"
BASELINE="87b46218b80a615cb10ad78d33315dd80af7d269dc5fb97a3724c3c030af7002"


def nvd_meta(raw):
    require(len(raw)<=16384,"Invalid NVD META")
    fields={}
    for line in raw.decode("ascii").splitlines():
        key,sep,val=line.partition(":")
        require(bool(sep) and key not in fields,"Invalid NVD META line")
        fields[key]=val.strip()
    size=int(fields["size"])
    compressed=int(fields["gzSize"])
    sha=fields["sha256"].lower()
    require(0<size<=MAX_EXPANDED and 0<compressed<=2*1024**3 and
            re.fullmatch(r"[a-f0-9]{64}",sha),"Invalid NVD feed bounds")
    version=fields["lastModifiedDate"]
    datetime.fromisoformat(version.replace("Z","+00:00"))
    return {"size":size,"compressed_size":compressed,"sha256":sha,"version":version}


def verify_gzip(path,meta):
    require(path.stat().st_size==meta["compressed_size"],"NVD compressed size mismatch")
    total=0
    h=hashlib.sha256()
    with gzip.open(path,"rb") as f:
        while chunk:=f.read(1024*1024):
            total+=len(chunk)
            require(total<=meta["size"],"NVD expanded size exceeds META")
            h.update(chunk)
    require(total==meta["size"] and h.hexdigest()==meta["sha256"],"NVD META digest mismatch")


class Stream:
    """Read one top-level JSON member or array element at a time, bounded."""
    def __init__(self, f):
        self.f=f
        self.buf=""
        self.pos=0
        self.eof=False
        self.decoder=json.JSONDecoder()
    def fill(self):
        self.buf=self.buf[self.pos:]
        self.pos=0
        chunk=self.f.read(65536)
        self.eof=not chunk
        self.buf+=chunk
        require(len(self.buf)<=MAX_RECORD,"JSON member exceeds budget")
    def peek(self):
        while True:
            while self.pos<len(self.buf) and self.buf[self.pos] in " \r\n\t":
                self.pos+=1
            if self.pos<len(self.buf):
                return self.buf[self.pos]
            if self.eof:
                return ""
            self.fill()
    def eat(self,c):
        require(self.peek()==c,"Unexpected JSON delimiter")
        self.pos+=1
    def value(self):
        require(bool(self.peek()),"Unexpected JSON end")
        while True:
            try:
                value,end=self.decoder.raw_decode(self.buf,self.pos)
            except json.JSONDecodeError:
                if self.eof:
                    raise
                self.fill()
                continue
            if end==len(self.buf) and not self.eof:
                self.fill()
                continue
            self.pos=end
            return value


def array_members(f,key,metadata):
    s=Stream(f)
    s.eat("{")
    seen=set()
    while s.peek()!="}":
        name=s.value()
        require(isinstance(name,str) and name not in seen,"Duplicate JSON member")
        seen.add(name)
        s.eat(":")
        if name==key:
            s.eat("[")
            if s.peek()!="]":
                while True:
                    yield s.value()
                    if s.peek()=="]":
                        break
                    s.eat(",")
            s.eat("]")
        else:
            metadata[name]=s.value()
        if s.peek()=="}":
            break
        s.eat(",")
        require(s.peek()!="}","Trailing JSON comma")
    s.eat("}")
    require(not s.peek() and key in seen,"Incomplete JSON feed")


def bounded_text(v,n=32768):
    return v[:n] if isinstance(v,str) else ""


def nvd_record(v):
    ident=identifier(v["id"],CVE)
    status=v["vulnStatus"]
    require(isinstance(status,str) and bool(status),"Invalid NVD status")
    descriptions=v.get("descriptions",[])
    description=next((bounded_text(d["value"]) for d in descriptions if d.get("lang")=="en"),"")
    weaknesses=[]
    for x in v.get("weaknesses",[]):
        for d in x.get("description",[]):
            value=d.get("value")
            if isinstance(value,str) and re.fullmatch(CWE,value):
                weaknesses.append({"id":value,"source":x.get("source",""),"type":x.get("type","")})
    scores=[]
    for key,version in (("cvssMetricV2","2.0"),("cvssMetricV30","3.0"),("cvssMetricV31","3.1"),("cvssMetricV40","4.0")):
        for x in v.get("metrics",{}).get(key,[]):
            m=x["cvssData"]
            n=m["baseScore"]
            require(type(n) in (int,float) and math.isfinite(n) and 0<=n<=10 and m["version"]==version)
            scores.append({"version":version,"source":x["source"],"type":x["type"],"vector":m["vectorString"],"base_score":n})
    configs=v.get("configurations",[])
    require(isinstance(configs,list))
    retained=len(canonical(configs).encode())<=512*1024
    return {"id":ident,"title":ident,"description":description,"status":status,
            "published":v["published"],"modified":v["lastModified"],
            "weaknesses":weaknesses,"cvss":scores,"configurations":configs if retained else [],
            "configurations_retained":retained,"record_sha256":digest(canonical(v).encode()),
            "applicability":"not_assessed"}


def nvd_rows(path,meta,year):
    verify_gzip(path,meta)
    header={}
    count=0
    with gzip.open(path,"rt",encoding="utf-8") as f:
        for item in array_members(f,"vulnerabilities",header):
            r=nvd_record(item["cve"])
            y=int(r["id"][4:8])
            require((y<=2002 if year==2002 else y==year),"Unexpected CVE year in NVD feed")
            count+=1
            require(count<=MAX_ROWS)
            yield ("cve_records" if r["status"].casefold()=="rejected" else "advisories"),r
    require(header.get("version")=="2.0" and header.get("totalResults")==count and count>0,
            "NVD feed count or version mismatch")


def epss_rows(path,meta):
    with gzip.open(path,"rt",encoding="utf-8",newline="") as f:
        line=f.readline(4096).strip()
        require(line.startswith("#"),"Missing EPSS version header")
        match=re.search(r"(\d{4}-\d{2}-\d{2})",line)
        require(match is not None,"Missing EPSS score date")
        date=match.group(1)
        datetime.strptime(date,"%Y-%m-%d")
        meta.update(version=date,model_header=line)
        reader=csv.DictReader(f)
        require(reader.fieldnames==["cve","epss","percentile"],"Unexpected EPSS columns")
        for row in reader:
            ident=identifier(row["cve"],CVE)
            score,percentile=float(row["epss"]),float(row["percentile"])
            require(all(math.isfinite(v) and 0<=v<=1 for v in (score,percentile)))
            yield "epss",{"id":ident,"title":ident,"description":"","date":date,
                          "probability":score,"percentile":percentile}


def capec_rows(path,meta):
    with zipfile.ZipFile(path) as z:
        items=[x for x in z.infolist() if not x.is_dir() and x.filename.lower().endswith(".xml")]
        require(len(items)==1 and 0<items[0].file_size<=64*1024*1024,"Invalid CAPEC archive")
        raw=z.read(items[0])
    require(b"\0" not in raw and b"<!DOCTYPE" not in raw.upper() and b"<!ENTITY" not in raw.upper(),"Unsafe CAPEC XML")
    root=ET.fromstring(raw)
    require(root.tag.rsplit("}",1)[-1]=="Attack_Pattern_Catalog" and root.get("Version")=="3.9")
    meta["version"]="3.9"
    for node in root.findall("./{*}Attack_Patterns/{*}Attack_Pattern"):
        ident=identifier("CAPEC-"+node.attrib["ID"],r"CAPEC-[1-9][0-9]{0,7}")
        related=sorted({identifier("CWE-"+x.attrib["CWE_ID"],CWE)
                        for x in node.findall("./{*}Related_Weaknesses/{*}Related_Weakness")})
        yield "attack_patterns",{"id":ident,"title":node.attrib["Name"],"description":text(node.find("./{*}Description")),
                                "status":node.get("Status","unknown"),"abstraction":node.get("Abstraction","unknown"),
                                "related_cwe_ids":related}


def osv_rows(path,meta):
    meta["version"]="archive_sha256:"+file_digest(path)
    total=0
    seen={}
    with zipfile.ZipFile(path) as z:
        infos=z.infolist()
        require(len(infos)<=MAX_ROWS,"Too many OSV archive members")
        for item in infos:
            if item.is_dir():
                continue
            name=item.filename.rsplit("/",1)[-1]
            require(name.endswith(".json") and 0<item.file_size<=MAX_RECORD,"Unexpected OSV member")
            total+=item.file_size
            require(total<=MAX_EXPANDED,"OSV expanded budget exceeded")
            raw=z.read(item)
            v=json.loads(raw)
            ident=identifier(v["id"],ID)
            require(name==ident+".json","OSV filename mismatch")
            sha=digest(canonical(v).encode())
            if ident in seen:
                require(seen[ident]==sha,"Conflicting duplicate OSV record")
                continue
            seen[ident]=sha
            aliases=sorted({identifier(x,ID) for x in v.get("aliases",[])})
            affected=v.get("affected",[])
            require(isinstance(affected,list))
            retained=len(canonical(affected).encode())<=512*1024
            packages=[]
            for entry in affected:
                package=entry.get("package")
                if package:
                    packages.append({"ecosystem":package["ecosystem"],"name":package["name"],
                                     "purl":package.get("purl","")})
            row={"id":ident,"title":bounded_text(v.get("summary"),4096) or ident,
                 "description":bounded_text(v.get("details")),"modified":v["modified"],
                 "withdrawn":v.get("withdrawn",""),"aliases":aliases,"packages":packages,
                 "affected_packages":affected if retained else [],"affected_retained":retained,
                 "severity":v.get("severity",[]),"record_sha256":sha,"applicability":"not_assessed"}
            yield "osv",row


def import_sources(previous,output,jobs,*,expected_snapshot=None):
    """Copy once, commit each complete source atomically. Failed feeds leave prior rows intact."""
    previous,output=Path(previous),Path(output)
    require(not output.exists() and not output.is_symlink(),"New output required")
    old=Catalog(previous)
    prior=old.sources()
    if expected_snapshot is not None:
        require(prior["snapshot"]==expected_snapshot,"Prior snapshot mismatch")
    require(any(s["name"]=="cve-list" for s in prior["sources"]),"Missing CVE List foundation")
    results=[]
    try:
        with closing(old.connect()) as src,closing(sqlite3.connect(output)) as db:
            src.backup(db)
            with db:
                db.execute("CREATE TABLE IF NOT EXISTS catalog_links (kind TEXT,target TEXT,id TEXT,source TEXT,PRIMARY KEY(kind,target,id,source))")
            for job in jobs:
                name=job["name"]
                path=Path(job["path"])
                meta={"name":name,"kind":job["kind"],"url":job["url"],
                      "sha256":file_digest(path),"retrieved_at":job["retrieved_at"]}
                if "meta" in job:
                    meta["version"]=job["meta"]["version"]
                    meta["uncompressed_sha256"]=job["meta"]["sha256"]
                before=db.execute("SELECT body FROM sources WHERE name=?",(name,)).fetchone()
                # Byte-identical source is already imported; do not reparse or change timestamp.
                if before and json.loads(before[0]).get("sha256")==meta["sha256"]:
                    results.append(dict(json.loads(before[0]),status="unchanged"))
                    continue
                try:
                    with db:
                        db.execute("DELETE FROM catalog_links WHERE source=?",(name,))
                        db.execute("DELETE FROM entries WHERE source=?",(name,))
                        count=0
                        states={}
                        rows=job["rows"](meta)
                        for kind,row in rows:
                            require(kind in (job["kind"],"cve_records") and count<MAX_ROWS,"Invalid source scope")
                            body=canonical(row)
                            require(len(body.encode())<=2*1024*1024,"Projected record too large")
                            db.execute("INSERT INTO entries VALUES(?,?,?,?,?)",(kind,row["id"],name,row["title"],body))
                            for target in row.get("aliases",[]) if kind=="osv" else row.get("related_cwe_ids",[]) if kind=="attack_patterns" else row.get("cve_ids",[]) if kind=="certfr" else []:
                                db.execute("INSERT OR IGNORE INTO catalog_links VALUES(?,?,?,?)",(kind,target,row["id"],name))
                            count+=1
                            state=row.get("status") or ("withdrawn" if row.get("withdrawn") else "active")
                            states[state]=states.get(state,0)+1
                        require(count>=job["minimum"],"Source unexpectedly small")
                        meta.update(count=count,state_counts=states)
                        db.execute("INSERT OR REPLACE INTO sources VALUES(?,?)",(name,canonical(meta)))
                        sources=[json.loads(r[0]) for r in db.execute("SELECT body FROM sources ORDER BY name")]
                        db.execute("UPDATE metadata SET snapshot=?",(digest(canonical(sources).encode()),))
                    results.append(dict(meta,status="imported"))
                except (OSError,ValueError,KeyError,TypeError,IndexError,sqlite3.Error,ET.ParseError,zipfile.BadZipFile,EOFError) as e:
                    results.append({"name":name,"status":"failed","reason":type(e).__name__,"detail":str(e)[:220]})
                print(name,results[-1]["status"],results[-1].get("count",""),flush=True)
            require(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok","Catalog integrity check failed")
            snapshot=db.execute("SELECT snapshot FROM metadata").fetchone()[0]
            counts=dict(db.execute("SELECT kind,count(*) FROM entries GROUP BY kind"))
    except BaseException:
        output.unlink(missing_ok=True)
        raise
    return {"schema":"appsec.bulk-intelligence.v1","snapshot":snapshot,"previous_snapshot":prior["snapshot"],
            "sources":results,"entry_counts":counts,"database_bytes":output.stat().st_size,
            "limitations":["source_records_not_unique_vulnerabilities","not_live","no_applicability_verdict",
                           "large_configurations_and_affected_ranges_retained_in_raw_archives_only",
                           "cpe_dictionary_and_match_feed_not_imported"]}
