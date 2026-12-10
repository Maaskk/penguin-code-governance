"""Bounded release-companion fixtures; no target repository execution.

These are explicit operator/CI acceptance profiles, not automatic worker jobs.
Artifacts are kept in a private new directory and no private source is sent.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET
import zipfile

from .operational_scan import bounded_process, environment, image_id
from .ecosystem import require, read_json
from .dojo_release_prepare import local_prefix

TOOLS={
    "findsecbugs":("https://github.com/find-sec-bugs/find-sec-bugs/releases/download/version-1.14.0/findsecbugs-cli-1.14.0.zip",
                   "ff546e16e596ade5b6534a6da87881e569429bf46dfd8faed63ca63cdd69b4f8"),
    "cosign":("https://github.com/sigstore/cosign/releases/download/v2.6.1/cosign-linux-amd64",
              "064954c5d8c7e3b28188eee5b1727b31c411550bc5fefd41aa672d3c761d103a")}
JAVA='''import java.security.MessageDigest;
public class DigestFixture {
    public static byte[] digest(byte[] input) throws Exception {
        return MessageDigest.getInstance("MD5").digest(input);
    }
}
'''
ZAP_TARGET="http://fixture:8080"
MAX=32*1024*1024

def sha(path):
    with path.open("rb") as f:
        h=hashlib.sha256()
        while data:=f.read(1024*1024):
            h.update(data)
    return h.hexdigest()

def persist(path,data):
    with path.open("x",encoding="utf8") as f:
        json.dump(data,f,indent=2,sort_keys=True)

def fetch(name,dest):
    url,expected=TOOLS[name]
    # Only fixed public release bytes. GitHub redirect is expected; verify
    # digest from release metadata before using any downloaded bytes.
    subprocess.run(["curl","-q","--fail","--silent","--show-error","--location",
                    "--proto","=https","--proto-redir","=https","--max-time","180",
                    "--max-filesize",str(256*1024*1024),"--output",str(dest),url],
                   env=environment(),check=True,timeout=190)
    require(sha(dest)==expected,"Release digest mismatch")

def unpack_jars(path,dest):
    dest.mkdir(mode=0o700)
    total=0
    with zipfile.ZipFile(path) as z:
        members=[i for i in z.infolist() if not i.is_dir() and i.filename.endswith(".jar")]
        require(2<=len(members)<=100,"Unexpected CLI archive")
        for item in members:
            p=Path(item.filename)
            require(not p.is_absolute() and ".." not in p.parts and p.parent.name=="lib",
                    "Invalid CLI archive member")
            total+=item.file_size
            require(total<=256*1024*1024 and 0<item.file_size<=64*1024*1024,"Archive budget")
            out=dest/p.name
            with z.open(item) as f,out.open("xb") as target:
                shutil.copyfileobj(f,target)
    jars=sorted(dest.glob("*.jar"))
    plugin=[p for p in jars if p.name=="findsecbugs-plugin-1.14.0.jar"]
    require(len(plugin)==1 and any(p.name=="spotbugs-4.9.3.jar" for p in jars),"CLI versions differ")
    return jars,plugin[0]

def parse_spotbugs(path,source):
    raw=path.read_bytes()
    require(0<len(raw)<=MAX and b"<!DOCTYPE" not in raw.upper() and b"<!ENTITY" not in raw.upper(),
            "Unsafe or oversized XML")
    root=ET.fromstring(raw)
    require(root.tag=="BugCollection" and root.get("version")=="4.9.3","Unexpected SpotBugs version")
    require(not root.findall("./Errors/Error") and not root.findall("./Errors/MissingClass"),"Incomplete bytecode analysis")
    digest=sha(path)
    findings=[]
    for i,bug in enumerate(root.findall("BugInstance")):
        require(i<2000,"Finding budget")
        if bug.get("category")!="SECURITY":
            continue
        locations=[l for l in bug.findall("SourceLine") if l.get("classname")=="DigestFixture"
                   and l.get("sourcepath")=="DigestFixture.java" and l.get("start","").isdigit()]
        require(bool(locations),"Security result lacks authored source binding")
        start=int(locations[0].get("start"))
        require(1<=start<=len(source.splitlines()),"Source line outside fixture")
        rule=bug.get("type","")
        require(re.fullmatch(r"[A-Z0-9_]{1,128}",rule) is not None,"Invalid rule")
        findings.append({"tool":"spotbugs-findsecbugs","rule":rule,"file":"DigestFixture.java",
                         "line":start,"priority":bug.get("priority"),"source_ref":digest+f"#/BugInstance/{i}"})
    require(any(x["rule"]=="WEAK_MESSAGE_DIGEST_MD5" for x in findings),"Expected fixture finding missing")
    return findings

def spotbugs(out):
    vm=subprocess.run(["java","-version"],env=environment(),capture_output=True,check=True,timeout=15)
    compiler=subprocess.run(["javac","-version"],env=environment(),capture_output=True,check=True,timeout=15)
    require(re.search(rb'version "17[.]',vm.stderr+vm.stdout) and
            re.search(rb'javac 17[.]',compiler.stdout+compiler.stderr),
            "Java 17 runtime and compiler required for this pinned fixture")
    archive=out/"findsecbugs-cli.zip"
    fetch("findsecbugs",archive)
    jars,plugin=unpack_jars(archive,out/"lib")
    source=out/"DigestFixture.java"
    source.write_text(JAVA)
    classes=out/"classes";classes.mkdir()
    subprocess.run(["javac","-proc:none","--release","11","-g","-d",str(classes),str(source)],
                   env=environment(),check=True,timeout=30)
    report=out/"spotbugs.xml"
    # Trusted authored fixture only. No Maven/Gradle scripts or target code run.
    # Match the upstream launcher home/layout and keep the plugin loader
    # separate from the core classpath. Capture stderr for this authored
    # fixture only (ordinary repository scanner logs stay restricted).
    java=["java","-Xmx768m","-Djava.awt.headless=true","-Dfindbugs.home="+str(out),
          "-cp",os.pathsep.join(str(p) for p in jars if p!=plugin),
          "edu.umd.cs.findbugs.LaunchAppropriateUI","-textui","-pluginList",str(plugin),
          "-xml:withMessages","-output",str(report),str(classes)]
    code=bounded_process([sys.executable,"-c",
         "import os,sys; os.dup2(1,2); os.execvp(sys.argv[1],sys.argv[1:])",*java],
         out/"scanner.log",timeout=120)
    if code!=0:
        with (out/"scanner.log").open("rb") as f:
            print(f.read(8192).decode("utf8","replace"))
    require(code==0,"SpotBugs invocation failed, exit "+str(code))
    findings=parse_spotbugs(report,JAVA)
    return {"status":"verified_fixture","spotbugs":"4.9.3","findsecbugs":"1.14.0",
            "java_major":17,"archive_sha256":sha(archive),"source_sha256":sha(source),
            "class_sha256":sha(classes/"DigestFixture.class"),"artifact_sha256":sha(report),
            "observations":findings,"target_executions":0,"scope":"authored_bytecode_only","review_required":True}

def provenance(artifact,revision):
    require(re.fullmatch(r"[a-f0-9]{40}",revision) is not None,"Expected release Git SHA")
    return {"_type":"https://in-toto.io/Statement/v1",
            "subject":[{"name":artifact.name,"digest":{"sha256":sha(artifact)}}],
            "predicateType":"https://appsec.example/fixture-provenance/v1",
            "predicate":{"source_revision":revision,"scope":"authored_release_fixture",
                         "production_approved":False}}

def cosign(out,revision):
    exe=out/"cosign"
    fetch("cosign",exe);exe.chmod(0o700)
    artifact=out/"artifact.json"
    persist(artifact,{"schema":"appsec.synthetic-release.v1","revision":revision})
    statement=out/"provenance.json"
    persist(statement,provenance(artifact,revision))
    with tempfile.TemporaryDirectory(prefix="appsec-local-sign-") as t:
        key=Path(t)/"fixture"
        env=dict(environment(),COSIGN_PASSWORD=secrets.token_hex(32))
        def cmd(args,ok=True):
            p=subprocess.run([str(exe),*args],env=env,stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE,timeout=60)
            require((p.returncode==0)==ok,"Unexpected Cosign verification result")
        cmd(["generate-key-pair","--output-key-prefix",str(key)])
        public=out/"fixture.pub";shutil.copyfile(key.with_suffix(".pub"),public)
        for target in (artifact,statement):
            sig=target.with_suffix(".sig")
            cmd(["sign-blob","--key",str(key.with_suffix(".key")),"--tlog-upload=false",
                 "--yes","--output-signature",str(sig),str(target)])
            verify=["verify-blob","--key",str(public),"--signature",str(sig),"--insecure-ignore-tlog=true"]
            cmd([*verify,str(target)])
            altered=Path(t)/"altered"
            altered.write_bytes(target.read_bytes()+b"\nchanged")
            cmd([*verify,str(altered)],ok=False)
    return {"status":"verified_local_signatures","cosign":"2.6.1","binary_sha256":sha(exe),
            "artifact_sha256":sha(artifact),"statement_sha256":sha(statement),
            "public_key_sha256":sha(public),"signature_sha256":{
                p.name:sha(p) for p in (artifact.with_suffix(".sig"),statement.with_suffix(".sig"))},
            "tampering_rejected":True,"transparency_log_used":False,
            "private_key_retained":False,"scope":"disposable_local_identity_not_public_provenance"}

def parse_zap(doc):
    require(isinstance(doc,dict) and doc.get("@version")=="2.17.1","Unexpected ZAP version")
    sites=doc["site"]
    require(isinstance(sites,list) and len(sites)==1 and sites[0]["@name"]==ZAP_TARGET,"Unexpected ZAP target")
    rows=[]
    for a in sites[0]["alerts"]:
        rule=a["pluginid"]
        require(isinstance(rule,str) and rule.isdigit(),"Invalid ZAP rule")
        for instance in a["instances"]:
            uri=urlsplit(instance["uri"])
            require(uri.scheme=="http" and uri.netloc=="fixture:8080" and not uri.username
                    and not uri.fragment and len(instance["uri"])<=1024,"Unexpected ZAP result origin")
            rows.append({"rule":rule,"risk":a["riskcode"],"path":uri.path,"method":instance["method"]})
            require(len(rows)<=2000,"ZAP observation budget")
    require(any(r["rule"]=="10038" for r in rows),"Expected missing CSP passive alert absent")
    return rows

def zap(out):
    prefix=local_prefix()
    env=environment()
    def docker(args,**kw):
        return subprocess.run([*prefix,*args],env=env,timeout=kw.pop("timeout",60),check=True,**kw)
    # Official stable channel is preparation only; the exact version is
    # checked before use and the local immutable image ID is used throughout.
    tag="ghcr.io/zaproxy/zaproxy:stable"
    docker(["pull",tag],timeout=600,stdout=subprocess.DEVNULL)
    image=image_id(tag)
    info=docker(["image","inspect","--format","{{json .RepoDigests}}",tag],capture_output=True)
    refs=json.loads(info.stdout)
    require(any(re.fullmatch(r"ghcr.io/zaproxy/zaproxy@sha256:[a-f0-9]{64}",x) for x in refs),"Image digest missing")
    version=docker(["run","--rm","--pull=never","--network","none",image,"zap.sh","-version"],capture_output=True)
    require(re.search(rb"(?<![\d.])2\.17\.1(?![\d.])",version.stdout+version.stderr),"Unexpected stable release version")
    suffix=secrets.token_hex(8)
    network="appsec-zap-"+suffix
    server=network+"-fixture";scanner=network+"-scanner"
    site=out/"site";site.mkdir(mode=0o755);site.chmod(0o755)
    page=site/"index.html";page.write_text("<!doctype html><html><head><title>Fixture</title></head><body>Passive test</body></html>")
    page.chmod(0o444)
    # Only these two disposable containers are attached. No host port.
    output=out/"output";output.mkdir(mode=0o777);output.chmod(0o777)
    common=["--pull=never","--network",network,"--cap-drop=ALL","--security-opt=no-new-privileges","--pids-limit=256"]
    try:
        docker(["network","create","--internal",network],stdout=subprocess.DEVNULL)
        docker(["run","-d","--name",server,"--network-alias","fixture",*common,"--memory=128m",
                "-v",f"{site}:/site:ro","--entrypoint","python3",image,"-m","http.server","8080",
                "--bind","0.0.0.0","--directory","/site"],stdout=subprocess.DEVNULL)
        for _ in range(30):
            p=subprocess.run([*prefix,"exec",server,"python3","-c",
              "import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:8080',timeout=1).status==200"],
              env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
            if p.returncode==0:
                break
            time.sleep(1)
        else:
            raise ValueError("Fixture unavailable")
        code=bounded_process([*prefix,"run","--rm","--name",scanner,*common,"--memory=3g","--cpus=2",
                  "-v",f"{output}:/zap/wrk:rw",image,"zap-baseline.py","-t",ZAP_TARGET,
                  "-m","1","-T","3","-J","report.json","-I"],out/"zap.log",timeout=300)
        require(code in (0,1,2),"ZAP baseline failed")
        raw=output/"report.json"
        rows=parse_zap(read_json(raw))
        return {"status":"verified_passive_fixture","version":"2.17.1","image_id":image,
                "registry_digests":refs,"artifact_sha256":sha(raw),"fixture_sha256":sha(page),
                "observations":rows,"exit_code":code,"scope":"isolated_authored_web_fixture",
                "active_scan":False,"external_targets":False,"review_required":True}
    finally:
        for name in (scanner,server):
            subprocess.run([*prefix,"rm","-f",name],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
        subprocess.run([*prefix,"network","rm",network],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("tool",choices=("spotbugs","cosign","zap"))
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--revision",required=True)
    a=p.parse_args()
    os.umask(0o077)
    out=a.output.absolute()
    out.mkdir(mode=0o700)
    fn={"spotbugs":spotbugs,"cosign":lambda d:cosign(d,a.revision),"zap":zap}[a.tool]
    result=fn(out)
    result.update(schema="appsec.release-companion.v1",release_revision=a.revision,
                  model_requests=0,automatic_decisions=0,production_approved=False)
    persist(out/"receipt.json",result)
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    main()
