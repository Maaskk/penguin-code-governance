"""Read-only bridge from an independently verified private admission to R3.

The existing scanner report and human lifecycle never change. Only exact
reported PURL candidate links and exact catalog advisory identities are used.
No automatic mappings, environment completeness claims, network, model,
scanner, private export, or automatic human decision.
"""
import argparse
from collections import Counter,defaultdict
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

from app.cpe_snapshot import encoded
from app.dependency_inventory import validate_inventory
from app.dependency_assessment import assess,verify,POLICY
from app.intelligence_cli import CatalogBatch,prepare_inputs
from app.product_pr import load_completed
from app.product_receipt import binding,validate
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,private_file,connect_read,file_identity
from benchmark.verify_private_pr import verify_admission

MAX_COMPONENTS=32
MAX_SELECTORS=100
MAX_CATALOG=16*1024**3
IDENTITY=re.compile(r"[A-Za-z0-9:_.-]{1,160}")
HASH=re.compile(r"[0-9a-f]{64}")
KINDS=("advisories","cve_records","osv")


def require(ok,message):
    if not ok:
        raise ValueError(message)


def sha(value):
    return hashlib.sha256(encoded(value).encode()).hexdigest()


def candidates(inventory):
    inventory=validate_inventory(inventory)
    components={r["source_ref"]:r for r in inventory["components"]}
    vulnerabilities={r["source_ref"]:r for r in inventory["vulnerabilities"]}
    grouped=defaultdict(list)
    skipped=Counter()
    for link in inventory["candidate_links"]:
        c=components[link["component_ref"]]
        v=vulnerabilities[link["vulnerability_ref"]]
        if not c["version"] or c["version"]!=v["package"]["installed_version"]:
            skipped["version_identity_mismatch"]+=1
            continue
        if not IDENTITY.fullmatch(v["vulnerability_id"]):
            skipped["unsupported_advisory_identity"]+=1
            continue
        grouped[c["source_ref"]].append(v)
    return [(components[ref],grouped[ref]) for ref in sorted(grouped)],dict(skipped)


def selectors(db,identities):
    # No fuzzy title/package matching; no automatic CPE mapping or broad
    # relation expansion. Missing records remain unknown rather than safe.
    if len(identities)>MAX_SELECTORS:
        return None
    result=[]
    for ident in sorted(set(identities)):
        require(IDENTITY.fullmatch(ident),"Invalid exact advisory identity")
        rows=db.execute("SELECT kind,id,source FROM entries WHERE kind IN (?,?,?) AND id=? "
                        "ORDER BY kind,id,source LIMIT ?",(*KINDS,ident,MAX_SELECTORS+1)).fetchall()
        if len(result)+len(rows)>MAX_SELECTORS:
            return None
        for kind,record_id,source in rows:
            require(kind in KINDS and record_id==ident and isinstance(source,str)
                    and 0<len(source)<=256,"Unexpected catalog selector")
            result.append({"kind":kind,"id":record_id,"source":source})
    return result


def assessed(report,batch,component,vulnerabilities,snapshot,*,as_of=None):
    inventory=report["dependency_inventory"]
    scope={"repository":report["repo"],"revision":report["commit"],
           "inventory_sha256":sha(inventory),"component_ref":component["source_ref"]}
    ids=sorted({v["vulnerability_id"] for v in vulnerabilities})
    selected=selectors(batch.session.db,ids)
    if selected is None:
        return {"status":"deferred_selector_budget","candidate_links":len(vulnerabilities)},None
    request={"admitted_report":report,"scope":scope,"snapshot":snapshot,"as_of":as_of}
    inputs=prepare_inputs(request)
    inputs.update(records=batch.records(selected),catalog_database_sha256=batch.sha256)
    receipt=assess(**inputs)
    require(verify(receipt,**inputs) and receipt["assessment"]["review_required"] is True
            and receipt["assessment"]["admitted_report_sha256"]==sha(report),
            "Independent assessment verification failed")
    data=receipt["assessment"]
    return {"status":"verified_assessment","candidate_links":len(vulnerabilities),
            "advisory_ids":len(ids),"catalog_records":len(selected),
            "missing_exact_advisory_ids":len(set(ids)-{r["id"] for r in selected}),
            "aggregate":data["aggregate"],"component_summary":data["component_summary"],
            "assessment_sha256":receipt["sha256"],
            "no_applicability_decision":True},receipt


def bound_report(job,database,repo,number,head,review_id):
    audit=verify_admission(job,database,repo,number,head,review_id)
    with worker_environment():
        dossier,reports=load_completed(job,repo,number,head)
    report,envelope=reports["ordinary"]
    with closing(connect_read(database)) as db:
        db.execute("BEGIN")
        row=db.execute("SELECT body FROM reports WHERE id=?",
                       (audit["reports"]["ordinary"]["run_id"],)).fetchone()
        require(row is not None,"Ordinary admitted report missing")
        stored=json.loads(row[0])
    require(stored["repo"]==repo and stored["commit"]==head
            and binding(stored)==binding(report),"Ordinary report binding differs")
    receipt,_=validate(envelope,stored)
    require(HASH.fullmatch(receipt["catalog_sha256"]) and HASH.fullmatch(receipt["snapshot"]),
            "Sealed catalog identity missing")
    return audit,stored,receipt


def write_new(folder,name,value):
    data=(encoded(value)+"\n").encode()
    require(len(data)<=4*1024*1024,"Private receipt exceeds budget")
    fd=os.open(folder/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def run(job,database,catalog,folder,repo,number,head,review_id,*,consent=False,as_of=None):
    require(consent is True,"Explicit private intelligence read consent required")
    if as_of is not None:
        from app.dependency_assessment import strict_timestamp
        strict_timestamp(as_of)
    database=private_file(database)
    folder=private_dir(folder)
    require(not any(folder.iterdir()),"New empty output required")
    job=private_dir(job)
    db_identity=file_identity(database)
    job_identity=file_identity(private_file(job/"pr.sqlite"))
    audit,report,receipt=bound_report(job,database,repo,number,head,review_id)
    snapshot=receipt["snapshot"]
    result={"schema":"appsec.admitted-intelligence-r3-preview.v1","policy":POLICY,"as_of":as_of,"status":"incomplete",
            "workspace_review_id":review_id,"admitted_report_sha256":sha(report),
            "catalog_snapshot":snapshot,"catalog_sha256":receipt["catalog_sha256"],
            "output":str(folder),"production_approved":False,"review_required":True,
            "automatic_decisions":0,"model_requests":0,"scanner_invocations":0,"external_writes":0,
            "repository_dependency_coverage":"not_established","catalog_checked":False,
            "assessments":[],"limitations":["exact_scanner_candidate_links_only",
                "not_exploitability_or_remediation","no_automatic_cpe_mapping",
                "no_complete_environment_assertion","missing_records_are_unknown",
                "local_consistency_not_attestation","preview_not_active_engine"]}
    pending=[]
    inventory=report.get("dependency_inventory")
    if inventory is None:
        result["status"]="no_dependency_inventory"
    else:
        selected,skipped=candidates(inventory)
        result.update(component_count=len(inventory["components"]),
                      native_observation_count=len(inventory["vulnerabilities"]),
                      candidate_link_count=len(inventory["candidate_links"]),
                      candidate_components=len(selected),unlinked_or_skipped=skipped,
                      budget_deferred_components=max(0,len(selected)-MAX_COMPONENTS),
                      artifact_status={k:v["status"] for k,v in inventory["artifacts"].items()})
        if not selected:
            result["status"]="no_exact_candidate_links"
        else:
            catalog=Path(catalog).absolute()
            private_dir(catalog.parent)
            require(catalog.is_file() and not catalog.is_symlink()
                    and 0<catalog.stat().st_size<=MAX_CATALOG,
                    "Bounded immutable catalog required")
            with CatalogBatch(catalog,snapshot,expected_sha256=receipt["catalog_sha256"]) as batch:
                for index,(component,rows) in enumerate(selected[:MAX_COMPONENTS],1):
                    row,envelope=assessed(report,batch,component,rows,snapshot,as_of=as_of)
                    if envelope is not None:
                        name=f"component-{index:04d}.json"
                        pending.append((name,envelope))
                        require(sum(len(encoded(v).encode()) for _,v in pending)<=16*1024*1024,
                                "Provisional receipt batch exceeds budget")
                        row["receipt_file"]=name
                    result["assessments"].append(row)
            result["catalog_checked"]=True
            result["status"]="verified_candidate_assessments"
    require(verify_admission(job,database,repo,number,head,review_id)==audit
            and file_identity(database)==db_identity
            and file_identity(private_file(job/"pr.sqlite"))==job_identity,
            "Original admission changed during preview")
    # Publish only after clean catalog context exit and original admission recheck.
    # Consumers must require the final receipt, written last; incomplete folders
    # are never accepted and are retained for diagnosis.
    for name,envelope in pending:
        write_new(folder,name,envelope)
    result["original_admission_unchanged"]=True
    result["semantic_status_counts"]=dict(Counter(
        row.get("aggregate",row["status"]) for row in result["assessments"]))
    write_new(folder,"receipt.json",result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--job",type=Path,required=True)
    p.add_argument("--database",type=Path,required=True)
    p.add_argument("--catalog",type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--number",type=int,required=True)
    p.add_argument("--head",required=True)
    p.add_argument("--review-id",required=True)
    p.add_argument("--as-of",help="Explicit evidence cutoff; absent means temporal status unknown")
    p.add_argument("--authorize-private-intelligence",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    try:
        with worker_environment():
            folder=Path(tempfile.mkdtemp(prefix="admitted-intelligence-",
                                        dir=private_dir(a.database.absolute().parent)))
            r=run(a.job,a.database,a.catalog,folder,a.repo,a.number,a.head,a.review_id,
                  consent=a.authorize_private_intelligence,as_of=a.as_of)
    except Exception as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"] in ("verified_candidate_assessments","no_exact_candidate_links",
                                 "no_dependency_inventory") else 2


if __name__=="__main__":
    raise SystemExit(main())
