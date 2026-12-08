"""Bounded SSH transport to a temporary network-isolated VPS Ollama worker.

Only enum-based public benchmark prompts. No forwarding, shell interpolation,
model installation, private source, retries, or hosted inference.
"""
import json
import re
import shlex
import subprocess

from .sql_selection import canonical

TARGET=r"[A-Za-z0-9_.-]+(?:@[A-Za-z0-9_.-]+)?"
WORKER=r"penguin-r1-isolated-[0-9a-f]{16}"
MODELS=("qwen2.5:0.5b","qwen2.5:1.5b")
ROUTES={("GET","/api/tags"),("POST","/api/generate")}
REMOTE=r'''
import http.client,json,os,re,subprocess,sys
name,method,path=sys.argv[1:]
assert re.fullmatch(r"penguin-r1-isolated-[0-9a-f]{16}",name)
assert (method,path) in {("GET","/api/tags"),("POST","/api/generate")}
row=json.loads(subprocess.check_output(["docker","inspect",name],timeout=10))[0]
assert row["Name"]=="/"+name and row["State"]["Running"]
assert row["Config"]["Labels"]["appsec.r1.isolated"]=="yes"
assert row["HostConfig"]["NetworkMode"]=="none"
assert not row["HostConfig"]["Privileged"]
assert not row["HostConfig"]["PortBindings"]
pid=row["State"]["Pid"]
assert type(pid) is int and pid>0
data=sys.stdin.buffer.read(4097)
assert len(data)<=4096
if method=="POST":
    obj=json.loads(data)
    assert obj["model"] in ("qwen2.5:0.5b","qwen2.5:1.5b") and obj["stream"] is False
    assert row["Config"]["Labels"].get("appsec.r1.model","qwen2.5:0.5b")==obj["model"]
    assert obj["options"]["num_predict"]==50 and obj["options"]["num_ctx"]==2048
else:
    assert not data
# Join only this disposable container's isolated network namespace.
child_code="""import http.client,sys
method,path=sys.argv[1:]
data=sys.stdin.buffer.read()
c=http.client.HTTPConnection('127.0.0.1',11434,timeout=120)
try:
    c.request(method,path,body=data or None,headers={'Content-Type':'application/json'})
    r=c.getresponse()
    if r.status!=200: raise SystemExit('Ollama HTTP '+str(r.status))
    raw=r.read(262145)
    if len(raw)>262144: raise SystemExit('Ollama response too large')
    sys.stdout.buffer.write(raw)
finally:
    c.close()
"""
subprocess.run(["nsenter","-t",str(pid),"-n","python3","-c",child_code,method,path],
               input=data,check=True,timeout=130)
'''


def require(ok):
    if not ok:
        raise ValueError("Invalid VPS model transport contract")


def ssh_args(target,port):
    require(isinstance(target,str) and re.fullmatch(TARGET,target) is not None and not target.startswith("-"))
    require(type(port) is int and 1<=port<=65535)
    return ["ssh","-T","-o","BatchMode=yes","-o","ConnectTimeout=10",
            "-o","StrictHostKeyChecking=yes","-o","ClearAllForwardings=yes",
            "-p",str(port),target]


def read_vps(target,port,worker,method,path,body=None,execute=subprocess.run):
    require(isinstance(worker,str) and re.fullmatch(WORKER,worker) is not None)
    require((method,path) in ROUTES)
    require((method=="GET" and body is None) or (method=="POST" and isinstance(body,dict)))
    if body is not None:
        require(body.get("model") in MODELS)
    data=canonical(body) if body is not None else b""
    require(len(data)<=4096)
    cmd=ssh_args(target,port)+[shlex.join(["python3","-c",REMOTE,worker,method,path])]
    reply=execute(cmd,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=150,check=True)
    require(len(reply.stdout)<=262144)
    return json.loads(reply.stdout)
