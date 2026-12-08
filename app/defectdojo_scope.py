"""Read-only explicit DefectDojo product/engagement/test scope verification.

Only known numeric IDs. No discovery by name, auto-create, mutation or fallback.
A successful check confirms observed relationships, not organizational intent,
permissions to write, server lifecycle policy, or future remote state.
"""
import json
import urllib.request

from .defectdojo_adapter import validate_endpoint,NoRedirect
from .evidence_memory import require

RESOURCES=("products","engagements","tests","test_types")


def get_scope_record(base,token,resource,identity):
    require(resource in RESOURCES and type(identity) is int and identity>0)
    require(isinstance(token,str) and bool(token) and all(33<=ord(c)<=126 for c in token))
    base=validate_endpoint(base)
    req=urllib.request.Request(base+f"/api/v2/{resource}/{identity}/",
        headers={"Authorization":"Token "+token,"Accept":"application/json"},method="GET")
    with urllib.request.build_opener(NoRedirect,urllib.request.ProxyHandler({})).open(req,timeout=20) as response:
        data=response.read(1024*1024+1)
    require(len(data)<=1024*1024)
    return json.loads(data)


def verify_scope(base,token,plan,product,read=get_scope_record):
    base=validate_endpoint(base)
    require(type(product) is int and product>0)
    p=plan["payload"]
    engagement,test=p["engagement"],p["test"]
    require(type(engagement) is int and engagement>0 and p["operation"] in ("import","reimport"))
    require((p["operation"]=="import" and test is None) or
            (p["operation"]=="reimport" and type(test) is int and test>0))
    reads=0
    def fetch(resource,identity):
        nonlocal reads
        reads+=1
        row=read(base,token,resource,identity)
        require(isinstance(row,dict) and type(row.get("id")) is int and row["id"]==identity)
        return row
    fetch("products",product)
    e=fetch("engagements",engagement)
    require(type(e.get("product")) is int and e["product"]==product)
    if test is not None:
        t=fetch("tests",test)
        require(type(t.get("engagement")) is int and t["engagement"]==engagement)
        require(type(t.get("test_type")) is int and t["test_type"]>0)
        kind=fetch("test_types",t["test_type"])
        require(kind.get("name")==p["fields"]["scan_type"])
    return {"schema":"appsec.defectdojo-scope.v1","status":"scope_verified",
            "product":product,"engagement":engagement,"test":test,
            "scan_type":p["fields"]["scan_type"],"plan_sha256":plan["sha256"],
            "remote_reads":reads,"remote_writes":0,"review_required":True,
            "limitations":["observed_relationships_only","operator_must_verify_intended_destination",
                           "not_write_authorization","remote_state_can_change","no_live_acceptance_claim"]}
