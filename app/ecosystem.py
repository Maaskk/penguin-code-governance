"""Pinned optional ecosystem adapters over the same authorized immutable Git scope.

No downloads or private-source network egress during a worker job. SAST/IaC
rows join the existing report; dependency evidence stays a separate companion.
"""
from collections import Counter
import hashlib
import json
import os
import stat
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit,unquote

from .operational_scan import capture,image_id,tree,materialize,hashfile
from .review import read_scan,identity,MAX_SARIF_BYTES
from .dependency_inventory import parse_sbom,bounded,string

# Exact upstream releases reviewed 2026-12-10. Runtime requires an explicit
# immutable registry digest, not these mutable version tags alone.
RELEASES={
    "syft":("anchore/syft","v1.57.2","Apache-2.0"),
    "checkov":("bridgecrew/checkov","3.4.14","Apache-2.0"),
    "zizmor":("ghcr.io/zizmorcore/zizmor","1.33.1","MIT"),
    "osv":("ghcr.io/google/osv-scanner","v2.7.1","Apache-2.0"),
    "conftest":("openpolicyagent/conftest","v0.71.1","Apache-2.0")}
ROOT=Path(__file__).resolve().parent
MANIFESTS={"requirements.txt","package-lock.json","npm-shrinkwrap.json","Pipfile.lock"}
OSV_ECOSYSTEM={"requirements.txt":"PyPI","Pipfile.lock":"PyPI",
               "package-lock.json":"npm","npm-shrinkwrap.json":"npm"}
POLICY=ROOT/"release-policy.rego"
def require(ok,message):
    if not ok:
        raise ValueError(message)

def validate(config):
    require(isinstance(config,dict) and set(config)=={"images","osv_cache"},"Invalid ecosystem configuration")
    images=config["images"]
    require(isinstance(images,dict) and bool(images) and set(images)<=set(RELEASES),"Invalid ecosystem tools")
    for name,ref in images.items():
        repo=RELEASES[name][0]
        require(isinstance(ref,str) and re.fullmatch(re.escape(repo)+r"@sha256:[a-f0-9]{64}",ref),
                "Exact reviewed registry and digest required")
    cache=config["osv_cache"]
    require(cache is None or isinstance(cache,str) and Path(cache).is_absolute(),"Invalid offline database location")
    return config

def read_json(path):
    require(path.is_file() and not path.is_symlink(),"Artifact missing")
    with path.open("rb") as f:
        raw=f.read(MAX_SARIF_BYTES+1)
    require(0<len(raw)<=MAX_SARIF_BYTES,"Artifact exceeds budget")
    return json.loads(raw)

def location(value,manifest):
    require(isinstance(value,str) and len(value)<=1024,"Invalid artifact location")
    if value.startswith("file:"):
        parsed=urlsplit(value)
        require(not parsed.netloc and not parsed.query and not parsed.fragment,"Unsupported URI")
        value=unquote(parsed.path)
    value=unquote(value).removeprefix("/src/").removeprefix("./")
    require(value in manifest,"Location outside admitted scope")
    return value

def relevant(tool,path):
    name=Path(path).name
    if tool=="zizmor":
        return path.startswith(".github/workflows/") and name.endswith((".yml",".yaml"))
    if tool=="checkov":
        return name=="Dockerfile" or name.endswith((".tf",".tf.json",".yaml",".yml")) and not path.startswith(".github/")
    return name in MANIFESTS

def version(tool,ref,folder,check):
    image=image_id(ref)
    dest=folder/(tool+".version.txt")
    code=capture(dest,image,["version"] if tool=="syft" else ["--version"],[],check=check)
    tag=RELEASES[tool][1].removeprefix("v")
    require(code==0 and re.search(r"(?<![\d.])"+re.escape(tag)+r"(?![\d.])",dest.read_text(errors="replace")),
            "Unexpected scanner version")
    return image

def staged(item,side,manifest,tool,src):
    source,entries=tree(item["checkout"],item[side])
    chosen={p:entries[p] for p in manifest if relevant(tool,p)}
    actual=materialize(source,chosen,src)
    require(actual=={p:manifest[p] for p in chosen},"Companion source differs")
    return actual

def copy_output(source,destination):
    fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        meta=os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_nlink==1 and 0<meta.st_size<=MAX_SARIF_BYTES,
                "Invalid scanner output file")
        raw=stream.read(MAX_SARIF_BYTES+1)
        require(len(raw)<=MAX_SARIF_BYTES,"Scanner output exceeds limit")
    with destination.open("xb") as f:
        f.write(raw)

def checkov_diagnostics(native,doc):
    reports=native if isinstance(native,list) else [native]
    require(bool(reports) and len(reports)<=32,"Checkov native report missing")
    issues=set()
    total=0
    for report in reports:
        summary=report["summary"]
        for key in ("passed","failed","skipped","parsing_errors"):
            require(type(summary[key]) is int and summary[key]>=0,"Invalid Checkov counts")
        total+=summary["failed"]+summary["skipped"]
        if summary["parsing_errors"]:
            issues.add("scanner_parse_error")
        if summary["skipped"]:
            issues.add("scanner_suppression")
    require(total==sum(len(run["results"]) for run in doc["runs"]),"Checkov native and SARIF counts differ")
    if not any(x["summary"]["passed"]+x["summary"]["failed"]+x["summary"]["skipped"] for x in reports):
        issues.add("no_checks_reported")
    return issues

def run_sarif(tool,image,src,manifest,dest,check):
    if not manifest:
        return [],{"sha256":None,"issues":["not_applicable_scope"],"results_read":0},None
    native=None
    if tool=="checkov":
        # Checkov 3.4.14 runner_registry emits files, not pure SARIF stdout.
        # Separate private output from read-only immutable source.
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"out";out.mkdir(mode=0o777);out.chmod(0o777)
            log=dest.with_suffix(".stdout")
            args=["-d","/src","--framework","terraform","kubernetes","dockerfile","--skip-download",
                  "--download-external-modules","false","--soft-fail","--custom-tool-name","Checkov",
                  "-o","sarif","-o","json","--output-file-path","/out/results.sarif,/out/results.json"]
            code=capture(log,image,args,[(src,"/src","ro"),(out,"/out","rw")],check=check)
            try:
                copy_output(out/"results.sarif",dest)
                native=dest.with_suffix(".native.json")
                copy_output(out/"results.json",native)
            except (OSError,ValueError):
                rows,receipt=read_scan(dest)
                receipt["issues"]=sorted(set(receipt["issues"])|{"native_output_missing"})
                return [],receipt,code
        dest.with_suffix(".exitcode").write_text(str(code)+"\n")
    else:
        args=["--offline","--no-config","--no-ignores","--format","sarif"]+["/src/"+p for p in sorted(manifest)]
        code=capture(dest,image,args,[(src,"/src","ro")],check=check)
    return parse_companion(tool,dest,manifest,code,native=native)

def checkov_location(raw_result,native,manifest):
    """Cross-bind SARIF to native failed check identity and exact container path.

    Checkov's repo_file_path is cwd-relative and not necessarily scan-root
    relative. Never strip arbitrary directories or match just a basename.
    """
    loc=raw_result["locations"][0]["physicalLocation"]
    uri=unquote(loc["artifactLocation"]["uri"])
    require(isinstance(uri,str) and len(uri)<=1024,"Invalid Checkov URI")
    line=loc["region"]["startLine"]
    candidates=set()
    reports=native if isinstance(native,list) else [native]
    for report in reports:
        for row in bounded(report.get("results",{}).get("failed_checks",[])):
            if row.get("check_id")!=raw_result["ruleId"]:
                continue
            span=row.get("file_line_range")
            if not isinstance(span,list) or len(span)!=2 or max(1,span[0])!=line:
                continue
            repo_path=row.get("repo_file_path")
            if not isinstance(repo_path,str) or repo_path.lstrip("/")!=uri:
                continue
            absolute=row.get("file_abs_path")
            require(isinstance(absolute,str) and absolute.startswith("/src/"),"Invalid native source root")
            path=absolute[len("/src/"):]
            require(path in manifest and row.get("file_path")=="/"+path,"Native source not admitted")
            candidates.add(path)
    require(len(candidates)==1,"Checkov location lacks unique native witness")
    return next(iter(candidates))

def parse_companion(tool,dest,manifest,code,native=None):
    rows,receipt=read_scan(dest)
    try:
        doc=read_json(dest)
        require(doc["version"]=="2.1.0" and doc["runs"] and all(
            run["tool"]["driver"]["name"].lower()==tool for run in doc["runs"]),"Unexpected SARIF driver")
        if native is not None:
            receipt["issues"]=sorted(set(receipt["issues"])|checkov_diagnostics(read_json(native),doc))
    except (KeyError,ValueError,TypeError,AttributeError):
        receipt["issues"]=sorted(set(receipt["issues"])|{"invalid_companion_report"})
        return [],receipt,code
    native_doc=read_json(native) if native is not None else None
    kept=[]
    for row in rows:
        try:
            ref=row["source_ref"].split("#/runs/")[1].split("/")
            raw_result=doc["runs"][int(ref[0])]["results"][int(ref[2])]
            if raw_result.get("suppressions"):
                receipt["issues"]=sorted(set(receipt["issues"])|{"scanner_suppression"})
                continue
            path=checkov_location(raw_result,native_doc,manifest) if tool=="checkov" else location(row["file"],manifest)
            row=dict(row,file=path)
        except (ValueError,KeyError,IndexError,TypeError):
            receipt["issues"]=sorted(set(receipt["issues"])|{"outside_input_scope"})
        else:
            kept.append(row)
    return kept,receipt,code

def compare_sides(tool,base,head):
    old,prior,_=base
    new,current,_=head
    counts=Counter(map(identity,old))
    findings=[]
    for row in new:
        key=identity(row)
        state="Baseline unavailable" if prior["issues"] else "Existing" if counts[key]>0 else "New"
        if counts[key]>0:
            counts[key]-=1
        findings.append(dict(row,tool=tool,state=state))
    return findings,{"base":prior,"head":current}

def osv_projection(doc,manifest,sha):
    records=[]
    packages=0
    for i,result in enumerate(bounded(doc["results"])):
        path=location(result["source"]["path"],manifest)
        for j,row in enumerate(bounded(result["packages"])):
            p=row["package"]
            name=string(p["name"],512);ver=string(p["version"],512);eco=string(p["ecosystem"],64)
            packages+=1
            require(packages<=2000,"Package budget exceeded")
            for k,v in enumerate(bounded(row.get("vulnerabilities",[]))):
                ident=string(v["id"],128)
                aliases=sorted(set(string(x,128) for x in bounded(v.get("aliases",[]),64)))
                require(re.fullmatch(r"[A-Za-z0-9_.:-]+",ident) and all(re.fullmatch(r"[A-Za-z0-9_.:-]+",a) for a in aliases),
                        "Invalid advisory identity")
                records.append({"source":path,"ecosystem":eco,"name":name,"version":ver,"id":ident,
                                "aliases":aliases,"source_ref":sha+f"#/results/{i}/packages/{j}/vulnerabilities/{k}"})
                require(len(records)<=2000,"Advisory budget exceeded")
    return packages,records

def cache_snapshot(cache,manifest,local):
    require(cache is not None,"Offline OSV cache required")
    result={}
    for eco in sorted({OSV_ECOSYSTEM[Path(p).name] for p in manifest}):
        rel=Path("osv-scalibr")/eco/"all.zip"
        src=Path(cache)/rel
        require(src.is_file() and not src.is_symlink() and 0<src.stat().st_size<=512*1024*1024,
                "Offline OSV ecosystem database unavailable")
        dest=local/rel
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.parent.chmod(0o755);dest.parent.parent.chmod(0o755)
        shutil.copyfile(src,dest);dest.chmod(0o444)
        result[str(rel)]=hashfile(dest)
    return result

def dependency(tool,image,src,manifest,folder,config,report,check):
    if not manifest:
        return {"status":"not_applicable_scope","observations":[]}
    dest=folder/(tool+".json")
    if tool=="syft":
        code=capture(dest,image,["scan","dir:/src","-o","cyclonedx-json"],[(src,"/src","ro")],check=check)
        require(code==0,"Syft execution incomplete")
        sha=hashfile(dest)
        spec,rows=parse_sbom(read_json(dest),sha)
        trivy={(x["name"],x["version"],x["purl"]) for x in report["dependency_inventory"]["components"]}
        syft={(x["name"],x["version"],x["purl"]) for x in rows}
        return {"status":"captured","artifact_sha256":sha,"spec":spec,"components":rows,
                "comparison":{"same_exact_identity":len(trivy&syft),"syft_only":len(syft-trivy),
                              "trivy_only":len(trivy-syft)},"coverage":"selected_manifests_only"}
    with tempfile.TemporaryDirectory() as t:
        cache=Path(t)/"cache";cache.mkdir(mode=0o755);cache.chmod(0o755)
        db=cache_snapshot(config["osv_cache"],manifest,cache)
        code=capture(dest,image,["scan","source","--offline","--format","json","--all-packages"]+
                     ["--lockfile=/src/"+p for p in sorted(manifest)],
                     [(src,"/src","ro"),(cache,"/osv","ro")],check=check,
                     container_env={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY":"/osv"})
        require(code in (0,1),"OSV scan incomplete")
        require(all(hashfile(cache/p)==sha for p,sha in db.items()),"Offline database changed")
    sha=hashfile(dest)
    packages,rows=osv_projection(read_json(dest),manifest,sha)
    require(packages>0 and (code==1)==bool(rows),"OSV package or exit status differs")
    return {"status":"captured","artifact_sha256":sha,"database_sha256":db,"packages":packages,
            "observations":rows,"coverage":"selected_manifest_advisory_matches_not_reachability"}

def policy_summary(report):
    return {"schema":"appsec.release-policy-input.v1",
            "scanner_statuses":report["tools"],
            "new_error_observations":sum(r["severity"]=="error" and r["state"]=="New" for r in report["findings"]),
            "human_review_required":True}

def expected_policy(value):
    failures=[]
    if not value["scanner_statuses"] or any(v!="complete" for v in value["scanner_statuses"].values()):
        failures.append("Scanner coverage is incomplete")
    if value["new_error_observations"]>0:
        failures.append("New scanner error observations require review")
    warnings=["Human review remains required"] if value["human_review_required"] else []
    return sorted(failures),warnings

def policy_check(image,summary,folder,check):
    dest=folder/"policy-input.json";dest.write_text(json.dumps(summary,sort_keys=True));dest.chmod(0o444)
    output=folder/"conftest.json"
    code=capture(output,image,["test","-p","/policy.rego","-o","json","/input.json"],
                 [(POLICY,"/policy.rego","ro"),(dest,"/input.json","ro")],check=check)
    rows=read_json(output)
    require(isinstance(rows,list) and len(rows)==1,"Unexpected policy output")
    row=rows[0]
    failures=sorted(x["msg"] for x in row.get("failures",[]))
    warnings=sorted(x["msg"] for x in row.get("warnings",[]))
    require(not row.get("exceptions") and (failures,warnings)==expected_policy(summary)
            and code==(1 if failures else 0),"Policy verification differs")
    return {"status":"evaluated","decision":"deny" if failures else "review" if warnings else "allow",
            "failures":failures,"warnings":warnings,"policy_sha256":hashfile(POLICY),
            "input_sha256":hashfile(dest),"artifact_sha256":hashfile(output),
            "automatic_decisions":0,"production_approved":False}

def run(item,folder,report,scans,check):
    config=validate(item["full_scan"]["ecosystem"])
    folder.mkdir(mode=0o700)
    result={}
    for tool,ref in config["images"].items():
        if tool=="conftest":
            continue
        check()
        try:
            image=version(tool,ref,folder,check)
            if tool in ("checkov","zizmor"):
                sides={}
                for side in ("base","head"):
                    with tempfile.TemporaryDirectory() as t:
                        src=Path(t)/"src"
                        manifest=staged(item,side,scans[side]["selected"],tool,src)
                        sides[side]=run_sarif(tool,image,src,manifest,folder/(side+"-"+tool+".sarif"),check)
                rows,coverage=compare_sides(tool,sides["base"],sides["head"])
                report["coverage"][tool]=coverage
                report["tools"][tool]="incomplete" if any(x["issues"] for x in coverage.values()) else "complete"
                report["findings"].extend(rows)
                result[tool]={"status":report["tools"][tool],"coverage":coverage,"observations":len(rows)}
            else:
                with tempfile.TemporaryDirectory() as t:
                    src=Path(t)/"src"
                    manifest=staged(item,"head",scans["head"]["selected"],tool,src)
                    result[tool]=dependency(tool,image,src,manifest,folder,config,report,check)
            result[tool].update(image=ref,local_image_id=image,version=RELEASES[tool][1])
        except TimeoutError:
            raise
        except (OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError) as exc:
            result[tool]={"status":"incomplete","reason":type(exc).__name__,"image":ref}
            if tool in ("checkov","zizmor"):
                report["tools"][tool]="incomplete"
                report["coverage"][tool]={side:{"sha256":None,"issues":["companion_failed"],"results_read":0}
                                          for side in ("base","head")}
    if "conftest" in config["images"]:
        ref=config["images"]["conftest"]
        check()
        try:
            image=version("conftest",ref,folder,check)
            summary=policy_summary(report)
            # Dependency companion failures are also visible to the policy.
            for tool in ("syft","osv"):
                if tool in result and result[tool]["status"]!="captured":
                    summary["scanner_statuses"]=dict(summary["scanner_statuses"],**{tool:"incomplete"})
            result["conftest"]=dict(policy_check(image,summary,folder,check),
                                    image=ref,local_image_id=image,version=RELEASES["conftest"][1])
        except TimeoutError:
            raise
        except (OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError) as exc:
            result["conftest"]={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    return {"tools":result,"artifacts":{p.name:hashfile(p) for p in folder.iterdir() if p.is_file()},
            "network_inside_scanners":False,"review_required":True}

def verify(folder,body):
    require(folder.is_dir() and not folder.is_symlink(),"Companion evidence missing")
    require({p.name for p in folder.iterdir()}==set(body["artifacts"]),"Companion artifact set changed")
    for name,sha in body["artifacts"].items():
        p=folder/name
        require(Path(name).name==name and p.is_file() and not p.is_symlink() and hashfile(p)==sha,
                "Companion artifact changed")
