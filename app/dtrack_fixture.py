"""Dependency-Track 4.14.0 synthetic BOM interoperability.

Explicit operator-controlled loopback service only. No auto-create, private
repository export, deletion, remote retry, or assertion of advisory freshness.
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import time
import uuid

from .workspace_recovery import private_dir,private_file

VERSION="4.14.0"
PROJECT_NAME="appsec-rc-fixture"
COMPONENT={"type":"library","name":"urllib3","version":"1.26.5",
           "purl":"pkg:pypi/urllib3@1.26.5","bom-ref":"pkg:pypi/urllib3@1.26.5"}
LIMIT=4*1024*1024

def require(ok,message):
    if not ok:
        raise ValueError(message)

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()

def sha(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def uid(value):
    require(isinstance(value,str) and str(uuid.UUID(value))==value,"Canonical UUID required")
    return value

def bom(revision):
    require(re.fullmatch(r"[a-f0-9]{40}",revision) is not None,"Pinned revision required")
    return {"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
            "metadata":{"component":{"type":"application","name":PROJECT_NAME,"version":revision}},
            "components":[dict(COMPONENT)]}

class Client:
    def __init__(self,port,key):
        require(type(port) is int and 1024<=port<=65535,"Explicit local port required")
        require(isinstance(key,str) and re.fullmatch(r"[A-Za-z0-9_.-]{16,256}",key) is not None,"Invalid key")
        self.port=port
        self.key=key

    def request(self,method,path,payload=None):
        require(method in ("GET","PUT") and path.startswith("/api/") and not any(c in path for c in "\r\n"),
                "Invalid API request")
        conn=http.client.HTTPConnection("127.0.0.1",self.port,timeout=10)
        try:
            conn.request(method,path,body=canonical(payload) if payload is not None else None,
                         headers={"X-Api-Key":self.key,"Content-Type":"application/json","Accept":"application/json"})
            response=conn.getresponse()
            raw=response.read(LIMIT+1)
            require(len(raw)<=LIMIT,"Response exceeds budget")
            if response.status not in (200,201,202):
                raise ValueError("Unexpected Dependency-Track HTTP status "+str(response.status))
            return json.loads(raw)
        finally:
            conn.close()

def scope(client,project,revision):
    version=client.request("GET","/api/version")
    require(version.get("version")==VERSION,"Unexpected Dependency-Track version")
    row=client.request("GET","/api/v1/project/"+project)
    require((row.get("uuid"),row.get("name"),row.get("version"))==(project,PROJECT_NAME,revision),
            "Project identity mismatch")
    return row

def components(client,project):
    rows=client.request("GET","/api/v1/component/project/"+project+"?pageNumber=1&pageSize=100")
    require(isinstance(rows,list) and len(rows)<=100,"Component readback invalid")
    return rows

def write_once(path,value):
    with path.open("x",encoding="utf8") as f:
        json.dump(value,f,indent=2,sort_keys=True)
        f.flush()
        os.fsync(f.fileno())

def run(client,project,revision,out,authorize=False,sleep=time.sleep):
    project=uid(project)
    document=bom(revision)
    out.mkdir(mode=0o700)
    before=scope(client,project,revision)
    require(not before.get("lastBomImport") and components(client,project)==[],
            "Dedicated unused fixture project required")
    contract={"schema":"appsec.dtrack-fixture.v1","version":VERSION,"project":project,
              "project_name":PROJECT_NAME,"revision":revision,"bom_sha256":sha(document)}
    write_once(out/"bom.json",document)
    if not authorize:
        result=dict(contract,status="scope_verified_no_upload",requests_sent=0,production_approved=False)
        write_once(out/"receipt.json",result)
        return result
    # Atomic shared reservation under operator-owned parent. One project can
    # only be dispatched once here, even if another output folder is chosen.
    reservation=out.parent/("dtrack-"+project+".reserved.json")
    write_once(reservation,contract)
    try:
        response=client.request("PUT","/api/v1/bom",{"project":project,
                    "bom":base64.b64encode(canonical(document)).decode()})
        token=uid(response["token"])
        write_once(out/"acknowledgement.json",{"token":token})
        for _ in range(60):
            state=client.request("GET","/api/v1/bom/token/"+token)
            require(type(state.get("processing")) is bool,"Invalid processing status")
            if not state["processing"]:
                break
            sleep(2)
        else:
            raise ValueError("BOM processing exceeded poll budget")
        # Event token completion alone does not guarantee visibility of the
        # committed component projection. Bounded read-only convergence.
        for _ in range(30):
            after=scope(client,project,revision)
            readback=components(client,project)
            if after.get("lastBomImport") and readback:
                break
            sleep(2)
        else:
            raise ValueError("Import readback did not converge")
        require(len(readback)==1,"Unexpected component count")
        row=readback[0]
        require(all(row.get(k)==COMPONENT[k] for k in ("name","version","purl")),
                "Component identity mismatch")
        observed={k:row[k] for k in ("name","version","purl")}
        try:
            metrics=client.request("GET","/api/v1/metrics/project/"+project+"/current")
            allowed=("components","vulnerabilities","critical","high","medium","low","unassigned")
            safe={k:metrics[k] for k in allowed if type(metrics.get(k)) is int and metrics[k]>=0}
            risk={"status":"readback" if safe.get("components")==1 else "not_ready","counts":safe,
                  "advisory_freshness":"not_verified"}
        except (ValueError,OSError,http.client.HTTPException,TypeError,AttributeError):
            risk={"status":"unavailable","advisory_freshness":"not_verified"}
        result=dict(contract,status="verified_synthetic_bom_readback",component=observed,metrics=risk,
                    requests_sent=1,production_approved=False,automatic_decisions=0,
                    limitations=["single_disposable_project","async_metrics_not_freshness_proof"])
    except (ValueError,OSError,http.client.HTTPException,KeyError,TypeError) as exc:
        result=dict(contract,status="manual_reconciliation_required",reason=type(exc).__name__,
                    requests_sent=1,automatic_retry=False,production_approved=False)
    write_once(out/"receipt.json",result)
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port",type=int,required=True)
    p.add_argument("--project",required=True)
    p.add_argument("--revision",required=True)
    p.add_argument("--key-file",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--authorize-synthetic-upload",action="store_true")
    a=p.parse_args()
    os.umask(0o077)
    output=a.output.absolute()
    private_dir(output.parent)
    key=private_file(a.key_file,512).read_text().strip()
    result=run(Client(a.port,key),a.project,a.revision,output,a.authorize_synthetic_upload)
    print(json.dumps(result,indent=2))
    return 0 if result["status"] in ("scope_verified_no_upload","verified_synthetic_bom_readback") else 2

if __name__=="__main__":
    raise SystemExit(main())
