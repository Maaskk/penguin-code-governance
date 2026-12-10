"""Disposable in-namespace HTTP acceptance client for Dependency-Track CI."""
import argparse
import http.client
import json
from pathlib import Path
import re
import secrets
import tempfile
from urllib.parse import urlencode
from app.dtrack_fixture import Client, VERSION, PROJECT_NAME, uid, run, require

def request(port,method,path,payload=None,*,bearer=None,form=False,expected=(200,201)):
    h={"Content-Type":"application/x-www-form-urlencoded" if form else "application/json",
       "Accept":"text/plain" if form else "application/json"}
    if bearer is not None:
        h["Authorization"]="Bearer "+bearer
    raw=urlencode(payload).encode() if form else json.dumps(payload).encode() if payload is not None else None
    c=http.client.HTTPConnection("127.0.0.1",port,timeout=15)
    try:
        c.request(method,path,raw,h)
        reply=c.getresponse()
        data=reply.read(4*1024*1024+1)
        require(len(data)<=4*1024*1024,"Response too large")
        require(reply.status in expected,f"Unexpected HTTP {reply.status} for {path}")
        return data.decode() if form else json.loads(data) if data else None
    finally:
        c.close()

def provision(port,revision):
    # Only a freshly launched disposable instance receives the well-known
    # first-boot password. No credential material is emitted to the receipt.
    password=secrets.token_urlsafe(32)+"Aa1!"
    request(port,"POST","/api/v1/user/forceChangePassword",
            {"username":"admin","password":"admin","newPassword":password,"confirmPassword":password},form=True)
    bearer=request(port,"POST","/api/v1/user/login",{"username":"admin","password":password},form=True).strip()
    require(re.fullmatch(r"[A-Za-z0-9_.-]{32,8192}",bearer) is not None,"Invalid auth reply")
    def admin(method,path,payload=None):
        return request(port,method,path,payload,bearer=bearer)
    team=uid(admin("PUT","/api/v1/team",{"name":"appsec-rc-upload"})["uuid"])
    for perm in ("BOM_UPLOAD","VIEW_PORTFOLIO"):
        admin("POST",f"/api/v1/permission/{perm}/team/{team}")
    key=admin("PUT",f"/api/v1/team/{team}/key")["key"]
    project=uid(admin("PUT","/api/v1/project",{"name":PROJECT_NAME,"version":revision,
                    "classifier":"APPLICATION","active":True})["uuid"])
    return Client(port,key),project

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--revision",required=True)
    a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix="appsec-dtrack-client-") as tmp:
        client,project=provision(8080,a.revision)
        receipt=run(client,project,a.revision,Path(tmp)/"bom-acceptance",True)
        print(json.dumps(receipt,indent=2))
        return 0 if receipt["status"]=="verified_synthetic_bom_readback" else 2
if __name__=="__main__":
    raise SystemExit(main())
