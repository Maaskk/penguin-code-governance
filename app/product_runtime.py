"""B3 shared review runtime: verified scanner artifacts -> human review.

Trusted local worker; no target execution, publication or automatic decisions.
Optional hosted A3 followup is limited to an authorized public fixture and a
fixed vocabulary. Raw source and advisory descriptions are not persisted.
"""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import zipfile

from .agents import audit
from .durable_workflow import advance,encode,digest
from .verify_bundle import verify
from .source_evidence import GitEvidence,EvidenceError,OID
from .vulnerability_metadata import summarize,validate
from .vulnerability_catalog import Catalog
from .secret_restrictions import restricted_files
from .provider_gateway import config,followup,PROVIDERS
from .dependency_correlation import pairs
from .product_investigation import inspect_case,route_for,MAX_SEMANTIC_CASES
from .product_governance import context,guidance
from .product_receipt import binding,build

STAGES=("A1_intake","A2_correlate","A3_investigate","A4_review")
MAX_CASES=32
MAX_LOOKUPS=256
MAX_ROWS=2000


def require(ok,message="Invalid product runtime contract"):
    if not ok:
        raise ValueError(message)


def hashfile(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):
            h.update(chunk)
    return h.hexdigest()


def private_db(path):
    path=Path(path)
    require(path.is_absolute() and path.parent.is_dir() and not path.parent.is_symlink()
            and not path.parent.stat().st_mode&0o077,"Private absolute database directory required")
    try:
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    except FileExistsError:
        pass
    else:
        os.close(fd)
    info=path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and not info.st_mode&0o077,
            "Private singly linked database required")
    return path


def load_bundle(bundle,repository,commit):
    require(isinstance(repository,str) and len(repository)<=200 and
            re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repository))
    require(isinstance(commit,str) and OID.fullmatch(commit))
    with zipfile.ZipFile(bundle) as z:
        require(len(z.infolist())<=256 and sum(x.filename=="report.json" for x in z.infolist())==1)
        info=z.getinfo("report.json")
        require(info.file_size<=7_500_000)
        report=json.loads(z.read(info))
        require(report["repo"]==repository and report["commit"]==commit,"Bundle scope mismatch")
        require(isinstance(report["findings"],list) and len(report["findings"])<=MAX_ROWS)
        require(verify(z,report).startswith("verified:"),"Verified current-format bundle required")
    return report


def runtime_hash(*,intelligence=False):
    root=Path(__file__).parent
    files=("product_runtime.py","agents.py","durable_workflow.py","verify_bundle.py","review.py",
           "source_evidence.py","vulnerability_catalog.py","vulnerability_metadata.py",
           "dependency_inventory.py","secret_restrictions.py","sarif_levels.py","provider_gateway.py","dependency_correlation.py","product_investigation.py","product_governance.py","product_receipt.py",
           "sql_evidence.py","sql_read_flow.py","collection_evidence.py","java/ProductSyntax.java",
           "java/SqlEvidence.java","java/SqlReadFlow.java","java/CollectionEvidence.java")
    if intelligence:
        from .product_intelligence_runtime import FILES
        files+=FILES
    return digest(encode({p:hashfile(root/p) for p in files}))


def compact_record(row):
    """Reference exact catalog record, not an inferred mapping or verdict."""
    result={"id":row["id"],"source":row["source"],"record_sha256":digest(encode(row))}
    # Fixed vocabulary/values; no copied untrusted prose or source excerpts.
    for key in ("status","date","modified","withdrawn","detail_status","closed_at"):
        val=row.get(key)
        if isinstance(val,str) and len(val)<=128:
            result[key]=val
    for key in ("probability","percentile","epss"):
        val=row.get(key)
        if type(val) in (int,float) and 0<=val<=1:
            result[key]=val
    scores=[]
    metrics=row.get("cvss") or []
    if isinstance(metrics,list):
        for m in metrics[:16]:
            if (isinstance(m,dict) and type(m.get("base_score")) in (float,int) and 0<=m["base_score"]<=10
                    and all(isinstance(m.get(k),str) and len(m[k])<=256 for k in ("version","source"))
                    and isinstance(m.get("type",""),str) and len(m.get("type",""))<=64):
                scores.append({"version":m["version"],"source":m["source"],"type":m.get("type",""),
                               "base_score":m["base_score"]})
        if scores:
            result["cvss"]=scores
        if len(metrics)>len(scores):
            result["cvss_omitted_count"]=len(metrics)-len(scores)
    return result


def correlate(report):
    # Discard publisher-derived reviews, trace, and decisions. Rebuild from
    # verified observations; link only unique native/SARIF representations.
    audited=audit({k:report[k] for k in ("repo","commit","findings","tools")})
    rows=[]
    inv=report.get("dependency_inventory")
    paired=pairs(audited["reviews"],inv) if inv and report["tools"].get("trivy")=="complete" else {}
    linked_ids={r["id"] for r in paired.values()}
    for r in audited["reviews"]:
        if r["id"] in linked_ids:
            continue
        for e in r["evidence"]:
            validate(e.get("vulnerability_metadata",[]))
        rows.append({"id":r["id"],"kind":"scanner_finding","file":r["file"],"line":r["line"],
                     "family":r["family"],"priority":r["priority"],
                     "relationship":r.get("correlation","single_observation"),
                     "evidence":[{k:e[k] for k in ("tool","rule","source_ref","location_index","file","line","severity","state")}
                                 for e in r["evidence"]],
                     "taxonomy":summarize(r["evidence"]),
                     "requirement":(r.get("asvs_assessment") or {}).get("id")})
    if inv:
        links={x["vulnerability_ref"]:x["component_ref"] for x in inv["candidate_links"]}
        for v in inv["vulnerabilities"]:
            r=paired.get(v["source_ref"])
            evidence=[{"tool":"trivy-native","source_ref":v["source_ref"]}]
            if r:
                evidence.extend({k:e[k] for k in ("tool","rule","source_ref","location_index","file","line","severity","state")} for e in r["evidence"])
            rows.append({"id":digest(encode([report["repo"],report["commit"],v["source_ref"]]))[:24],
                         "kind":"dependency_observation","file":v["target"],"line":0,
                         "family":"dependency","priority":v["scanner_severity"],
                         "relationship":"unique_reported_package_representation" if r else "native_observation_not_sarif_linked",
                         "evidence":evidence,
                         **({"linked_sarif_case":r["id"]} if r else {}),
                         "package":v["package"],"component_ref":links.get(v["source_ref"]),
                         "scanner_cvss":v["cvss"],
                         "taxonomy":summarize([v]+(r["evidence"] if r else [])),"requirement":None})
    require(len({r["id"] for r in rows})==len(rows),"Ambiguous case identity")
    return rows


def source_anchor(source,case,restricted):
    if case["file"] in restricted or any(e["tool"]=="gitleaks" for e in case["evidence"]):
        return {"status":"restricted","citation":None}
    route=route_for(case)
    docker=route is not None and route[0]=="dockerfile"
    allowed=("semgrep","bandit","pmd","trivy-iac") if docker else ("semgrep","bandit","pmd")
    if case["kind"]!="scanner_finding" or not all(e["tool"] in allowed for e in case["evidence"]):
        return {"status":"not_source_location","citation":None}
    if source is None:
        return {"status":"checkout_not_supplied","citation":None}
    if not case["line"] and not docker:
        return {"status":"no_line","citation":None}
    try:
        line=case["line"] or 1
        c=source.lookup(case["file"],line,line)
        if not source.verify(c):
            return {"status":"unverified","citation":None}
        return {"status":"verified_location_not_semantics",
                "citation":{k:c[k] for k in ("id","commit","path","blob","sha256","start","end")}}
    except EvidenceError:
        return {"status":"source_unavailable","citation":None}


def lookup_specs(taxonomy):
    if not taxonomy:
        return []
    specs=[]
    for ident in taxonomy["cwe_ids"][:8]:
        specs.extend([("weaknesses",ident,False),("attack_patterns",ident,True)])
    for ident in taxonomy["cve_ids"][:8]:
        specs.extend((kind,ident,related) for kind,related in (
            ("advisories",False),("cve_records",False),("kev",False),("epss",False),
            ("osv",True),("certfr",True)))
    for ident in taxonomy["advisory_ids"][:8]:
        specs.append(("osv",ident,False))
    return specs


def run(bundle,catalog_path,database,repository,commit,*,checkout=None,max_cases=MAX_CASES,
        secret_bundle=None,provider=None,model=None,intelligence=False,as_of=None,aliases=False,osv_archive=None):
    require(type(max_cases) is int and 1<=max_cases<=MAX_CASES)
    require(type(intelligence) is bool and (intelligence or as_of is None),"Explicit R3 mode required")
    require(type(aliases) is bool and (intelligence or not aliases),"Explicit R3 alias mode required")
    require(osv_archive is None or (intelligence and aliases),"Retained OSV recovery requires alias mode")
    require(not (intelligence and provider),"R3 and hosted followup are separate modes")
    intel=None
    if intelligence:
        from .product_intelligence_runtime import configuration
        intel=configuration(as_of,aliases=aliases)
    bundle=Path(bundle);catalog_path=Path(catalog_path)
    require(bundle.is_file() and not bundle.is_symlink() and catalog_path.is_file() and not catalog_path.is_symlink())
    report=load_bundle(bundle,repository,commit)
    bundle_hash=hashfile(bundle)
    catalog=Catalog(catalog_path)
    snapshot=catalog.sources()["snapshot"]
    catalog_hash=hashfile(catalog_path)
    if osv_archive is not None:
        from .legacy_osv import bind_archives
        osv_archive=bind_archives(catalog,osv_archive)
        intel["retained_osv_archives"]={name:value[1] for name,value in osv_archive.items()}
    source=GitEvidence(checkout,commit) if checkout is not None else None
    restricted=restricted_files(report)
    secret_hash=None
    if secret_bundle is not None:
        secret_report=load_bundle(secret_bundle,repository,commit)
        require(secret_report["tools"]=={"gitleaks":"incomplete"},"Expected restricted companion report")
        restricted|=restricted_files(secret_report)
        secret_hash=hashfile(secret_bundle)
    gateway=config(provider,model) if provider else None
    if gateway:
        require(repository=="synthetic/dependency-fixture" and commit=="a"*40 and checkout is None and secret_bundle is None,
                "Hosted pilot limited to operator-authorized public dependency fixture")
    contract={"schema":"appsec.product-runtime.v1","repository":repository,"commit":commit,
              "bundle_sha256":bundle_hash,"report_binding":binding(report),"catalog_sha256":catalog_hash,"snapshot":snapshot,
              "runtime_sha256":runtime_hash(intelligence=True) if intel else runtime_hash(),"checkout":str(Path(checkout).resolve()) if checkout else None,
              "secret_bundle_sha256":secret_hash,"max_cases":max_cases,"max_lookups":MAX_LOOKUPS,"max_semantic_cases":MAX_SEMANTIC_CASES,
              "mode":"public_catalog_hosted_followup" if gateway else "deterministic_local"}
    if intel:
        contract["dependency_intelligence"]=intel
    if gateway:
        contract["gateway"]=gateway
    db=private_db(database)
    executed=[]
    def execute(stage,previous):
        executed.append(stage)
        if stage=="A1_intake":
            # load_bundle above verifies even on replay; no fresh scanner run.
            return {"tool":"verify.bundle","status":"verified","bundle_sha256":bundle_hash,
                    "scanner_status":report["tools"],"coverage":report["coverage"],
                    "observations":len(report["findings"]),"native_dependency_observations":
                    len(report.get("dependency_inventory",{}).get("vulnerabilities",[])),
                    "fresh_scanner_runs":0}
        if stage=="A2_correlate":
            rows=correlate(report)
            # Deterministic ordering, explicit bounded selection. No silent closure.
            priority={"error":0,"CRITICAL":0,"HIGH":1,"warning":1,"MEDIUM":2,"note":3,"LOW":3}
            rows.sort(key=lambda r:(priority.get(r["priority"],4),r["id"]))
            selected=rows[:max_cases]
            anchors={r["id"]:source_anchor(source,r,restricted) for r in selected}
            return {"tool":"correlate.observations","status":"completed","total_cases":len(rows),
                    "selected_cases":selected,"deferred_cases":len(rows)-len(selected),"anchors":anchors,
                    "source_lookups":sum(a["status"] in ("verified_location_not_semantics","source_unavailable","unverified") for a in anchors.values())}
        if stage=="A3_investigate":
            cache={}
            events=[]
            investigations=[]
            semantic_attempts=0
            for case in previous["A2_correlate"]["selected_cases"]:
                refs=[]
                missing=0
                specs=lookup_specs(case["taxonomy"])
                for kind,ident,related in specs:
                    key=(kind,ident,related)
                    if key not in cache:
                        if len(cache)>=MAX_LOOKUPS:
                            missing+=1
                            continue
                        q=catalog.related(kind,ident,limit=3) if related else catalog.query(kind,limit=3,exact=ident)
                        require(q["snapshot"]==snapshot,"Catalog snapshot changed")
                        result={"tool":"catalog."+kind,"id":ident,"relation":related,"status":q["status"],
                                "total":q["total"],"records":[compact_record(x) for x in q["items"]],
                                "truncated":q["total"]>len(q["items"])}
                        result["receipt_id"]=digest(encode(result))
                        cache[key]=result
                        events.append(result)
                    refs.append(cache[key]["receipt_id"])
                tax=case["taxonomy"] or {}
                anchor=previous["A2_correlate"]["anchors"][case["id"]]
                permitted=semantic_attempts<MAX_SEMANTIC_CASES
                if permitted and route_for(case) and anchor["status"]=="verified_location_not_semantics":
                    semantic_attempts+=1
                semantic=inspect_case(source,case,anchor,allowed=permitted)
                attention=context(case,[e for e in events if e["receipt_id"] in refs])
                investigations.append({"case":case["id"],"status":"insufficient_evidence",
                     "taxonomy":case["taxonomy"],"lookup_receipts":refs,"deferred_lookups":missing,
                     "semantic":semantic,"attention":attention,
                     "taxonomy_limit_reached":any(len(tax.get(k,[]))>8 for k in ("cve_ids","cwe_ids","advisory_ids")),
                     "applicability":"not_assessed","review_required":True})
            result={"tool":"catalog.lookup","snapshot":snapshot,"lookups":events,
                    "actual_queries":len(events),"investigations":investigations,
                    "semantic_verifiers":"bounded_rule_dispatch","semantic_attempts":semantic_attempts}
            if intel:
                from .product_intelligence_runtime import assess_cases
                result["dependency_intelligence"]=assess_cases(report,previous["A2_correlate"]["selected_cases"],
                    restricted,catalog_path,snapshot,catalog_hash,intel,osv_archive=osv_archive)
            if gateway:
                result["hosted_followup"]=followup(gateway,events,catalog,snapshot)
            return result
        if stage=="A4_review":
            requirements={}
            queue=[]
            investigations={x["case"]:x for x in previous["A3_investigate"]["investigations"]}
            for case in previous["A2_correlate"]["selected_cases"]:
                ident=case["requirement"]
                if ident and ident not in requirements:
                    r=catalog.query("requirements",limit=3,exact=ident)
                    require(r["snapshot"]==snapshot)
                    requirements[ident]={"status":r["status"],"records":[compact_record(x) for x in r["items"]]}
                anchor=previous["A2_correlate"]["anchors"][case["id"]]
                investigation=investigations[case["id"]]
                queue.append({"case":case["id"],"kind":case["kind"],"status":"insufficient_evidence",
                     "priority_source":"scanner_reported","priority":case["priority"],
                     "source_status":anchor["status"],"requirement":ident,
                     "requirement_status":"insufficient_evidence" if ident else "not_mapped",
                     "attention":investigation["attention"]["attention"],"semantic_status":investigation["semantic"]["status"],
                     "guidance":guidance(case,investigation["semantic"]),
                     "review_required":True,"decision":None})
            if intel:
                evidence=previous["A3_investigate"]["dependency_intelligence"]
                for row in queue:
                    if row["case"] in evidence:
                        row["dependency_intelligence"]=evidence[row["case"]]
            queue.sort(key=lambda x:(x["attention"]!="known_exploitation_reference",
                                      {"error":0,"CRITICAL":0,"HIGH":1,"warning":1,"MEDIUM":2,"note":3,"LOW":3}.get(x["priority"],4),x["case"]))
            return {"tool":"review.prepare","queue":queue,"requirements":requirements,
                    "actual_requirement_queries":len(requirements),
                    "deferred_cases":previous["A2_correlate"]["deferred_cases"],
                    "automatic_decisions":0,"review_required":True,
                    **({"hosted_followup_receipt":previous["A3_investigate"]["hosted_followup"]} if gateway else {})}
        raise ValueError("Unknown role")
    for _ in STAGES:
        result=advance(db,contract,execute,stages=STAGES)
        if result["status"]!="paused":
            break
    # Prevent a changed artifact/catalog from being represented as the pinned run.
    require(hashfile(bundle)==bundle_hash and hashfile(catalog_path)==catalog_hash,"Input changed during run")
    if secret_bundle is not None:
        require(hashfile(secret_bundle)==secret_hash,"Companion changed during run")
    hosted=result["outputs"].get("A3_investigate",{}).get("hosted_followup",{})
    attempted=hosted.get("decision",{}).get("attempted",False)
    # A failed/in-flight A3 stage may have attempted a call; never report a certain zero.
    uncertain=bool(gateway and result["pending_stage"]=="A3_investigate" and result["status"] in ("failed","in_flight"))
    return {"schema":"appsec.product-runtime-result.v1","contract":contract,
            "status":result["status"],"completed":result["completed"],"outputs":result["outputs"],
            "executed_stages_this_invocation":executed,"model_requests":None if uncertain else int(attempted),"fresh_scanner_runs":0,
            "review_required":True,"production_approved":False,
            "limitations":["trusted_operator_bundle_to_repository_binding","local_read_only_catalog",
                           "source_location_not_semantic_proof","bounded_selection_not_full_triage",
                           "unique_reported_representation_links_not_applicability","no_private_source_transmission",
                           "hosted_pilot_public_fixture_only","syntax_not_runtime_flow_or_exploitability","workspace_receipt_separate_publication"]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bundle",type=Path,required=True)
    p.add_argument("--catalog",type=Path,required=True)
    p.add_argument("--database",type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--commit",required=True)
    p.add_argument("--checkout",type=Path)
    p.add_argument("--secret-bundle",type=Path)
    p.add_argument("--max-cases",type=int,default=MAX_CASES)
    p.add_argument("--provider",choices=PROVIDERS)
    p.add_argument("--model")
    p.add_argument("--authorize-r3-intelligence",action="store_true")
    p.add_argument("--authorize-osv-aliases",action="store_true")
    p.add_argument("--osv-archive",type=Path,action="append",help="Exact retained OSV archive; repeat for shards")
    p.add_argument("--as-of",help="Explicit evidence cutoff, never inferred")
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--receipt-output",type=Path)
    a=p.parse_args()
    os.umask(0o077)
    require(not a.output.exists() and not a.output.is_symlink(),"New output required")
    result=run(a.bundle,a.catalog,a.database,a.repo,a.commit,checkout=a.checkout,
               max_cases=a.max_cases,secret_bundle=a.secret_bundle,provider=a.provider,model=a.model,
               intelligence=a.authorize_r3_intelligence,as_of=a.as_of,aliases=a.authorize_osv_aliases,osv_archive=a.osv_archive)
    a.output.write_bytes(encode(result)+b"\n")
    if a.receipt_output and result["status"]=="review_ready":
        require(not a.receipt_output.exists() and not a.receipt_output.is_symlink(),"New receipt path required")
        a.receipt_output.write_bytes(encode(build(result))+b"\n")
    print(json.dumps({"status":result["status"],"completed":result["completed"],
                      "executed_stages":result["executed_stages_this_invocation"],
                      "output":str(a.output)},indent=2))
    return 0 if result["status"]=="review_ready" else 2

if __name__=="__main__":
    raise SystemExit(main())
