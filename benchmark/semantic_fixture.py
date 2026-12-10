"""Authored synthetic scanner evidence for the current worker/reader boundary.

Never loads a private report, source checkout, catalog or credentials. The
same four-route fixture drives the host API regression and disposable HTTP
probe. Scanner artifacts are authored test inputs, not actual scanner runs.
"""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import zipfile

from app.product_runtime import run
from app.product_receipt import build,validate
from app.review import compare
from app.workspace_recovery import private_dir
from benchmark.release_rehearsal import git

EXPECTED={"urlopen_named_call","password_like_literal","docker_stage_user_missing",
          "docker_stage_healthcheck_missing"}
MARKER="SYNTHETIC_ONLY_VALUE"
REPOS={"team/repo","synthetic/operational-fixture"}


def require(ok,message):
    if not ok:
        raise ValueError(message)


def fixture(directory,repo):
    require(repo in REPOS,"Synthetic fixture repository required")
    root=private_dir(directory)
    checkout=root/"repo"
    checkout.mkdir(mode=0o700)
    git(checkout,"init","-q")
    (checkout/"example.py").write_text("import urllib.request\nurllib.request.urlopen(url)\npassword = '"+MARKER+"'\n")
    (checkout/"Dockerfile").write_text("FROM fixture\nRUN echo hello\n")
    git(checkout,"add","--","example.py","Dockerfile")
    git(checkout,"-c","user.name=Fixture","-c","user.email=fixture@example.invalid",
        "-c","commit.gpgsign=false","-c","core.hooksPath=/dev/null","commit","-qm","synthetic semantic fixture")
    rev=git(checkout,"rev-parse","HEAD").decode().strip()
    evidence=root/"evidence"
    evidence.mkdir(mode=0o700)
    def alert(rule,path,line):
        return {"ruleId":rule,"level":"warning","message":{"text":"Authored synthetic observation"},
                "locations":[{"physicalLocation":{"artifactLocation":{"uri":path},
                "region":{"startLine":line}}}]}
    rows={"bandit":[alert("B310","example.py",2),alert("B105","example.py",3)],
          "trivy-iac":[alert("DS-0002","Dockerfile",1),alert("DS-0026","Dockerfile",2)]}
    for tool,results in rows.items():
        for side in ("base","head"):
            p=evidence/f"{side}-{tool}.sarif"
            p.write_text(json.dumps({"version":"2.1.0","runs":[{"tool":{"driver":{"name":tool}},
                 "invocations":[{"executionSuccessful":True}],
                 "results":results if side=="head" else []}]}))
            p.with_suffix(".exitcode").write_text("0\n")
    coverage={}
    tools,findings=compare(evidence,list(rows),coverage)
    require(tools=={"bandit":"complete","trivy-iac":"complete"} and len(findings)==4,
            "Synthetic normalized observation inventory differs")
    report={"repo":repo,"commit":rev,"title":"Synthetic semantic receipt",
            "tools":tools,"findings":findings,"coverage":coverage}
    bundle=root/"bundle.zip"
    with zipfile.ZipFile(bundle,"x") as archive:
        archive.writestr("report.json",json.dumps(report))
        for p in sorted(evidence.iterdir()):
            archive.write(p,"evidence/"+p.name)
    catalog=root/"catalog.sqlite"
    with closing(sqlite3.connect(catalog)) as db,db:
        db.execute("CREATE TABLE metadata(snapshot TEXT PRIMARY KEY)")
        db.execute("INSERT INTO metadata VALUES(?)",("a"*64,))
        db.execute("CREATE TABLE sources(name TEXT PRIMARY KEY,body TEXT)")
        db.execute("CREATE TABLE entries(kind TEXT,id TEXT,source TEXT,title TEXT,body TEXT,PRIMARY KEY(kind,id,source))")
        db.execute("CREATE TABLE catalog_links(kind TEXT,target TEXT,id TEXT,source TEXT,PRIMARY KEY(kind,target,id,source))")
    catalog.chmod(0o600)
    result=run(bundle,catalog,root/"runtime.sqlite",repo,rev,checkout=checkout)
    require(result["status"]=="review_ready",
            "Synthetic worker incomplete: "+str(result["status"])+" completed="+str(result["completed"]))
    envelope=build(result)
    validate(envelope,report)
    observations={v for c in envelope["receipt"]["cases"] for v in c["observations"]}
    require(observations==EXPECTED and len(envelope["receipt"]["cases"])==4
            and all(c["semantic_status"]=="syntactic_observation" and c["citation_ids"]
                    for c in envelope["receipt"]["cases"]),"Synthetic semantic observation inventory differs")
    require(MARKER not in json.dumps(result) and MARKER not in json.dumps(report)
            and result["model_requests"]==result["fresh_scanner_runs"]==0,
            "Synthetic fixture disclosure or execution differs")
    return {"report":report,"envelope":envelope}
