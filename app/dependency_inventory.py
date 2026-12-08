"""Revision-bound dependency evidence, independent of SARIF correlation.

Retain exact public advisory and package identities reported by a scanner.
Never infer package applicability or a fix from catalog presence.
"""
import hashlib
import json
import math
from pathlib import Path
import re

if __package__:
    from .vulnerability_metadata import extract, validate as validate_facts
else:
    from vulnerability_metadata import extract, validate as validate_facts

SCHEMA="appsec.dependency-inventory.v1"
MAX_RAW=32*1024*1024
MAX_ROWS=2000
MAX_PROJECTION=2*1024*1024
FILES={"sbom":"dependencies.cdx.json","trivy":"head-trivy.native.json"}
STATUS={"captured","missing","failed","invalid"}
HASH=r"[0-9a-f]{64}"


def require(ok,message="Invalid dependency inventory"):
    if not ok:
        raise ValueError(message)


def string(v,limit=1024):
    require(isinstance(v,str) and len(v)<=limit and not any(ord(c)<32 for c in v))
    return v


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def bounded(v,n=MAX_ROWS):
    require(isinstance(v,list) and len(v)<=n)
    return v


def purl(v):
    v=string(v,2048)
    require(not v or v.startswith("pkg:"))
    return v


def parse_sbom(doc,digest):
    require(doc["bomFormat"]=="CycloneDX")
    spec=string(doc["specVersion"],16)
    require(re.fullmatch(r"1\.[0-9]{1,2}",spec) is not None)
    rows=[]
    def visit(items,prefix,depth):
        require(depth<=8)
        for i,c in enumerate(bounded(items)):
            ref=prefix+"/"+str(i)
            row={"name":string(c["name"],512),"version":string(c.get("version",""),512),
                 "type":string(c["type"],64),"purl":purl(c.get("purl","")),
                 "bom_ref":string(c.get("bom-ref",""),2048),"source_ref":digest+"#"+ref}
            rows.append(row)
            require(len(rows)<=MAX_ROWS)
            if c.get("components"):
                visit(c["components"],ref+"/components",depth+1)
    visit(doc.get("components",[]),"/components",0)
    return spec,rows


def scores(value):
    require(isinstance(value,dict) and len(value)<=64)
    result=[]
    for origin,metrics in sorted(value.items()):
        origin=string(origin,128)
        require(isinstance(metrics,dict))
        for key,version in (("V2","2.0"),("V3","3.x"),("V40","4.0")):
            score=metrics.get(key+"Score")
            vector=metrics.get(key+"Vector")
            if score is None and vector is None:
                continue
            require(score is None or (type(score) in (int,float) and math.isfinite(score) and 0<=score<=10))
            vector=string(vector or "",512)
            ver=version
            if key=="V3" and vector.startswith("CVSS:3."):
                ver=vector.split("/",1)[0].removeprefix("CVSS:")
                require(ver in ("3.0","3.1"))
            result.append({"source":origin,"version":ver,"score":score,"vector":vector})
    return result


def parse_trivy(doc,digest):
    require(type(doc.get("SchemaVersion")) is int and doc["SchemaVersion"]==2)
    rows=[]
    # A successful Trivy scan can omit Results entirely for an empty target.
    # Preserve the scan receipt; zero records does not mean comprehensive coverage.
    results=doc.get("Results")
    for i,target in enumerate(bounded([] if results is None else results)):
        require(isinstance(target,dict))
        target_name=string(target["Target"],2048)
        ecosystem=string(target.get("Type",""),128)
        values=target.get("Vulnerabilities")
        for j,v in enumerate(bounded([] if values is None else values)):
            ident=string(v["VulnerabilityID"],160)
            require(bool(ident))
            ids=extract(ident,{"properties":{"cwe":v.get("CweIDs",[])}},{})
            for fact in ids:
                fact["origin"]="trivy_vulnerability_id" if fact["origin"]=="rule_id" else "trivy_cwe_ids"
            package=v.get("PkgIdentifier") or {}
            require(isinstance(package,dict))
            severity=string(v["Severity"],32)
            require(severity in {"UNKNOWN","LOW","MEDIUM","HIGH","CRITICAL"})
            rows.append({"source_ref":f"{digest}#/Results/{i}/Vulnerabilities/{j}",
                         "target":target_name,"ecosystem":ecosystem,"vulnerability_id":ident,
                         "package":{"name":string(v["PkgName"],512),"installed_version":string(v["InstalledVersion"],512),
                                    "fixed_version":string(v.get("FixedVersion",""),1024),
                                    "purl":purl(package.get("PURL",""))},
                         "scanner_severity":severity,"vulnerability_metadata":validate_facts(ids),
                         "cvss":scores(v.get("CVSS") or {})})
            require(len(rows)<=MAX_ROWS)
    return rows


def artifact(kind,raw,exit_code):
    receipt={"sha256":sha(raw) if raw is not None else None,"status":"missing","count":0}
    if raw is None:
        return receipt,[],None
    if exit_code!=0:
        receipt["status"]="failed"
        return receipt,[],None
    try:
        require(0<len(raw)<=MAX_RAW)
        doc=json.loads(raw)
        if kind=="sbom":
            spec,rows=parse_sbom(doc,receipt["sha256"])
        else:
            spec,rows=None,parse_trivy(doc,receipt["sha256"])
        require(len(json.dumps(rows,ensure_ascii=True).encode())<=MAX_PROJECTION//2,"Projection exceeds limit")
    except (ValueError,KeyError,TypeError,AttributeError,OverflowError,RecursionError):
        receipt["status"]="invalid"
        return receipt,[],None
    receipt.update(status="captured",count=len(rows))
    return receipt,rows,spec


def project(payloads):
    a,components,spec=artifact("sbom",*payloads["sbom"])
    b,vulnerabilities,_=artifact("trivy",*payloads["trivy"])
    # PURL matches are only candidate links; never match by name alone.
    by_purl={}
    for c in components:
        if c["purl"]:
            by_purl.setdefault(c["purl"],[]).append(c["source_ref"])
    links=[]
    for v in vulnerabilities:
        p=v["package"]["purl"]
        candidates=by_purl.get(p,[]) if p else []
        if len(candidates)==1:
            links.append({"vulnerability_ref":v["source_ref"],"component_ref":candidates[0],
                          "relationship":"exact_reported_purl_candidate"})
    return {"schema":SCHEMA,"artifacts":{"sbom":a,"trivy":b},"sbom_spec_version":spec,
            "components":components,"vulnerabilities":vulnerabilities,"candidate_links":links,
            "applicability":"not_assessed","review_required":True}


def read_local(folder):
    result={}
    for kind,name in FILES.items():
        path=folder/name
        if path.is_file():
            with path.open("rb") as f:
                raw=f.read(MAX_RAW+1)
            require(len(raw)<=MAX_RAW,"Dependency artifact exceeds budget")
            receipt=path.with_suffix(".exitcode")
            code=receipt.read_text().strip() if receipt.is_file() else ""
            result[kind]=(raw,0 if code=="0" else 1)
        else:
            result[kind]=(None,1)
    return result


def validate_inventory(data):
    # Store admission validates the bounded projection and every receipt/ref.
    # The artifact verifier separately recomputes the entire projection.
    require(isinstance(data,dict) and set(data)=={"schema","artifacts","sbom_spec_version",
        "components","vulnerabilities","candidate_links","applicability","review_required"})
    require(data["schema"]==SCHEMA and data["applicability"]=="not_assessed" and data["review_required"] is True)
    require(len(json.dumps(data,allow_nan=False,ensure_ascii=True).encode())<=MAX_PROJECTION)
    require(set(data["artifacts"])==set(FILES))
    refs={}
    for kind,field,pattern in (("sbom","components",r"#/components/\d+(?:/components/\d+)*"),
                               ("trivy","vulnerabilities",r"#/Results/\d+/Vulnerabilities/\d+")):
        r=data["artifacts"][kind]
        rows=bounded(data[field])
        require(isinstance(r,dict) and set(r)=={"sha256","status","count"} and r["status"] in STATUS)
        require(type(r["count"]) is int and r["count"]==len(rows))
        require((r["sha256"] is None and r["status"]=="missing") or
                (isinstance(r["sha256"],str) and re.fullmatch(HASH,r["sha256"]) and r["status"]!="missing"))
        require(r["status"]=="captured" or not rows)
        for row in rows:
            ref=row["source_ref"]
            require(r["sha256"] is not None and isinstance(ref,str) and re.fullmatch(r["sha256"]+pattern,ref))
            require(ref not in refs)
            if kind=="sbom":
                require(set(row)=={"name","version","type","purl","bom_ref","source_ref"})
                for key,n in (("name",512),("version",512),("type",64),("bom_ref",2048)):
                    string(row[key],n)
                purl(row["purl"])
            else:
                require(set(row)=={"source_ref","target","ecosystem","vulnerability_id","package",
                                   "scanner_severity","vulnerability_metadata","cvss"})
                string(row["target"],2048);string(row["ecosystem"],128);string(row["vulnerability_id"],160)
                require(row["scanner_severity"] in {"UNKNOWN","LOW","MEDIUM","HIGH","CRITICAL"})
                package=row["package"]
                require(set(package)=={"name","installed_version","fixed_version","purl"})
                for key,n in (("name",512),("installed_version",512),("fixed_version",1024)):
                    string(package[key],n)
                purl(package["purl"])
                validate_facts(row["vulnerability_metadata"])
                for metric in bounded(row["cvss"],192):
                    require(set(metric)=={"source","version","score","vector"})
                    string(metric["source"],128);string(metric["vector"],512)
                    require(metric["version"] in ("2.0","3.x","3.0","3.1","4.0"))
                    n=metric["score"]
                    require(n is None or (type(n) in (int,float) and math.isfinite(n) and 0<=n<=10))
            refs[ref]=(kind,row)
    spec=data["sbom_spec_version"]
    require((data["artifacts"]["sbom"]["status"]=="captured" and isinstance(spec,str) and re.fullmatch(r"1\.[0-9]{1,2}",spec))
            or (data["artifacts"]["sbom"]["status"]!="captured" and spec is None))
    linked=set()
    for link in bounded(data["candidate_links"]):
        require(set(link)=={"vulnerability_ref","component_ref","relationship"} and
                link["relationship"]=="exact_reported_purl_candidate")
        vr,cr=link["vulnerability_ref"],link["component_ref"]
        require(vr in refs and cr in refs and refs[vr][0]=="trivy" and refs[cr][0]=="sbom" and vr not in linked)
        p=refs[vr][1]["package"]["purl"]
        require(bool(p) and p==refs[cr][1]["purl"])
        require(sum(c["purl"]==p for c in data["components"])==1)
        linked.add(vr)
    return data
