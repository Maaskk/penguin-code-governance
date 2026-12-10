"""Durable A4/A3 source-projection investigation after verified revision follow-up.

Local read-only catalog. Metadata observations only; no raw descriptions,
package names, configurations, model calls, inferred identities or decisions.
"""
from collections import Counter
import json
import re

from .dependency_followup import require,verify as verify_followup
from .product_receipt import digest
from .durable_workflow import advance

SCHEMA="appsec.source-followup.v1"
STAGES=("A4_select","A3_read","A4_verify")
MAX_TASKS=20
MAX_ROWS=100
MAX_BYTES=3*1024*1024
TOOLS={
    "review_original_osv_record":"inspect_osv_projection",
    "review_nvd_configuration_evidence":"inspect_nvd_configuration_projection",
    "review_source_projection":"inspect_cve_list_projection",
}
IDENT=re.compile(r"[A-Za-z0-9:_.-]{1,160}")
CVE=re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def menu(followup,report,envelope,other_report,other_envelope,*,budget):
    require(type(budget) is int and 0<=budget<=MAX_TASKS,"Invalid source follow-up budget")
    require(set(followup)=={"plan","response","verification"},"Invalid prior follow-up")
    verified=verify_followup(followup["plan"],followup["response"],report,envelope,other_report,other_envelope)
    require(verified==followup["verification"],"Prior follow-up verification differs")
    rows=followup["response"]["response"]["results"]
    groups=[]
    for row in rows:
        # Only named tools and a stable priority, not model-generated queries.
        tasks=[{"case":row["case"],"tool":tool,"reason":reason}
               for reason,tool in TOOLS.items() if reason in row["human_followups"]]
        if tasks:
            groups.append(tasks)
    all_tasks=[]
    # First pass gives each case a tool before spending budget on second/third.
    for i in range(len(TOOLS)):
        all_tasks.extend(group[i] for group in groups if len(group)>i)
    return {"schema":SCHEMA,"sender":"A4","recipient":"A3",
            "prior_response_sha256":followup["response"]["sha256"],
            "receipt_sha256":envelope["sha256"],"comparison_receipt_sha256":other_envelope["sha256"],
            "catalog_sha256":envelope["receipt"]["catalog_sha256"],
            "snapshot":envelope["receipt"]["snapshot"],"budget":budget,
            "eligible_tasks":len(all_tasks),"deferred_tasks":max(0,len(all_tasks)-budget),
            "tasks":all_tasks[:budget],"review_required":True}


def classify(tool,body):
    if tool=="inspect_nvd_configuration_projection":
        if str(body.get("status","")).casefold()=="rejected":
            return "rejected_record"
        if body.get("configurations_retained") is False:
            return "configuration_not_retained"
        configs=body.get("configurations")
        if body.get("configurations_retained") is True and isinstance(configs,list):
            return "configuration_retained" if configs else "configuration_empty"
        return "configuration_projection_unavailable"
    if tool=="inspect_cve_list_projection":
        if isinstance(body.get("affected_products_summary"),list):
            return "affected_summary_present" if body["affected_products_summary"] else "affected_summary_empty"
        return "summary_projection_unavailable"
    if tool=="inspect_osv_projection":
        if body.get("affected_retained") is False:
            return "affected_not_retained"
        if body.get("affected_retained") is True and isinstance(body.get("affected_packages"),list):
            return "affected_projection_retained" if body["affected_packages"] else "affected_projection_empty"
        return "affected_projection_unavailable"
    raise ValueError("Unknown source tool")


def inspect(db,tool,ident):
    require(tool in TOOLS.values() and isinstance(ident,str) and IDENT.fullmatch(ident),"Invalid source tool subject")
    if tool=="inspect_nvd_configuration_projection":
        rows=db.execute("SELECT kind,id,source,length(CAST(body AS BLOB)) FROM entries "
                        "WHERE kind IN ('advisories','cve_records') AND id=? "
                        "AND (source='nvd' OR source LIKE 'nvd-bulk:%') ORDER BY kind,id,source LIMIT 101",(ident,)).fetchall()
    elif tool=="inspect_cve_list_projection":
        rows=db.execute("SELECT kind,id,source,length(CAST(body AS BLOB)) FROM entries "
                        "WHERE kind IN ('advisories','cve_records') AND id=? "
                        "AND source='cve-list' ORDER BY kind,id,source LIMIT 101",(ident,)).fetchall()
    else:
        rows=db.execute("SELECT kind,id,source,length(CAST(body AS BLOB)) FROM entries "
                        "WHERE kind='osv' AND id=? ORDER BY id,source LIMIT 101",(ident,)).fetchall()
        if CVE.fullmatch(ident) and db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='catalog_links'").fetchone():
            rows+=db.execute("SELECT e.kind,e.id,e.source,length(CAST(e.body AS BLOB)) FROM catalog_links l "
                             "JOIN entries e ON e.kind=l.kind AND e.id=l.id AND e.source=l.source "
                             "WHERE l.kind='osv' AND l.target=? ORDER BY e.id,e.source LIMIT 101",(ident,)).fetchall()
    rows=sorted(set(rows))
    if len(rows)>MAX_ROWS or any(type(row[3]) is not int or not 0<row[3]<=1024*1024 for row in rows) or sum(r[3] for r in rows)>MAX_BYTES:
        return {"status":"source_budget_deferred","records":0,"projection_counts":{},"record_digests":[]}
    counts=Counter(); hashes=[]
    for kind,rid,source,size in rows:
        raw=db.execute("SELECT body FROM entries WHERE kind=? AND id=? AND source=?",(kind,rid,source)).fetchone()
        require(raw is not None and len(raw[0].encode())==size,"Source record changed")
        body=json.loads(raw[0])
        require(isinstance(body,dict) and body.get("id")==rid,"Source record identity differs")
        if tool=="inspect_osv_projection" and rid!=ident:
            aliases=body.get("aliases")
            if not (isinstance(aliases,list) and len(aliases)<=100 and all(isinstance(a,str) for a in aliases)
                    and ident in aliases and {a for a in aliases if CVE.fullmatch(a)}=={ident}
                    and not CVE.fullmatch(rid)):
                continue
        counts[classify(tool,body)]+=1
        hashes.append(digest({"kind":kind,"id":rid,"source":source,"record":body}))
    return {"status":"projection_observed" if hashes else "source_not_observed",
            "records":len(hashes),"projection_counts":dict(counts),"record_digests":sorted(hashes)}


def source_subjects(report,envelope):
    from .product_receipt import validate
    body,cases=validate(envelope,report)
    native={v["source_ref"]:v for v in report.get("dependency_inventory",{}).get("vulnerabilities",[])}
    subjects={}
    for row in body["cases"]:
        ev=row.get("dependency_intelligence")
        if not ev or row["semantic_status"]=="restricted" or ev["status"]=="restricted":
            continue
        refs=[r["source_ref"] for r in cases[row["id"]]["refs"] if r["tool"]=="trivy-native"]
        require(len(refs)==1 and refs[0] in native,"Native source subject missing")
        ident=native[refs[0]]["vulnerability_id"]
        if IDENT.fullmatch(ident):
            subjects[row["id"]]=ident
    return subjects


def read_tasks(message,db,subjects):
    cache={}; results=[]
    for task in message["tasks"]:
        require(task["tool"] in TOOLS.values() and task["case"] in subjects,"Unapproved source task")
        key=(task["tool"],subjects[task["case"]])
        if key not in cache:
            cache[key]=inspect(db,*key)
        results.append({"case":task["case"],"tool":task["tool"],"observation":cache[key],
                        "applicability":"not_assessed","review_required":True})
    body={"schema":SCHEMA,"sender":"A3","recipient":"A4","task_sha256":digest(message),
          "results":results,"tool_executions":len(results),"unique_catalog_queries":len(cache),
          "model_requests":0,"automatic_decisions":0,"review_required":True}
    return {"sha256":digest(body),"response":body}


def verify_read(message,response,db,subjects):
    require(response==read_tasks(message,db,subjects),"Source investigation replay differs")
    rows=response["response"]["results"]
    return {"status":"verified_source_followup","tool_executions":len(rows),
            "unique_catalog_queries":response["response"]["unique_catalog_queries"],
            "tool_counts":dict(Counter(r["tool"] for r in rows)),
            "projection_counts":dict(sum((Counter(r["observation"]["projection_counts"]) for r in rows),Counter())),
            "deferred_tasks":message["deferred_tasks"],"task_sha256":digest(message),
            "response_sha256":response["sha256"],"automatic_decisions":0,
            "review_required":True,"production_approved":False}


def run(database,session,followup,report,envelope,other_report,other_envelope,*,budget=MAX_TASKS):
    message=menu(followup,report,envelope,other_report,other_envelope,budget=budget)
    require(session.sha256==message["catalog_sha256"] and
            session.db.execute("SELECT snapshot FROM metadata").fetchone()==(message["snapshot"],),
            "Catalog identity differs")
    subjects=source_subjects(report,envelope)
    # Only approved local tasks and a bound physical catalog. Durable control
    # rejects changed plans and never retries an uncertain reserved stage.
    contract={"schema":SCHEMA,"policy":"round_robin_source_projection_v1","plan_sha256":digest(message)}
    def execute(stage,outputs):
        if stage=="A4_select":
            return message
        require(outputs["A4_select"]==message,"Persisted plan differs")
        if stage=="A3_read":
            return read_tasks(message,session.db,subjects)
        if stage=="A4_verify":
            return verify_read(message,outputs["A3_read"],session.db,subjects)
        raise ValueError("Unknown source follow-up stage")
    for _ in STAGES:
        result=advance(database,contract,execute,stages=STAGES)
        if result["status"]!="paused":
            break
    if result["status"]=="review_ready":
        require(result["outputs"]["A4_verify"]==verify_read(message,result["outputs"]["A3_read"],session.db,subjects),
                "Completed source receipt differs")
    return result
