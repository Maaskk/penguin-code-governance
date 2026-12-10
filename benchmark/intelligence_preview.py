"""Run reviewed collaborator intelligence code in a disposable local archive.

The candidate is a single additive child of the exact current integration
commit, not a merge, release or deployment. Its original 25 implementation/test
blobs are pinned to the collaborator's tested Git revision. Only explicit
operator consent permits executing the candidate. No fetching, pip installs,
scanners, provider calls, full feed acquisition, service or repository writes.
"""
import argparse
import hashlib
import io
from importlib.metadata import version,PackageNotFoundError
import json
import os
from pathlib import Path,PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile

from app.workspace_recovery import private_dir
from app.trusted_pr import worker_environment
from benchmark.release_rehearsal import ROOT,git

TESTED_REVISION="9d7b76ee6fc9c99280a49f97a3ebf960b13856fe"
EXPECTED_BLOBS={
    "app/advisory_identity.py": "65cdb6888f4773ac3eefb9c5aa7363767c129026",
    "app/certfr_refresh.py": "a42dc3bb50cf6e7b308a8e4dfd090a6eda445440",
    "app/cpe_acquisition.py": "8f406ae26fdf56a5c9d980007957656c9bda2af8",
    "app/cpe_documents.py": "994523ee588465558859e966bad7cc3fe6833a03",
    "app/cpe_lookup.py": "19dd5481a4c1578e7ed64767299713bf3ca35f35",
    "app/cpe_profile.py": "abfa97926a5251d376f12ad7307a1942ed0d77ff",
    "app/cpe_snapshot.py": "4bd5e6a45c4039e460d1b3dfcc1b3e0f4473d9ae",
    "app/dependency_assessment.py": "c9e2b1d346dc76ed298aa52efcffbeed7161c3b5",
    "app/dependency_mapping.py": "3946d0a6d3b82b022dfcfae06ab43b4f953120e0",
    "app/intelligence_cli.py": "1194650ac86356f793e85e60a1f1e38e7450c3e5",
    "app/snapshot_session.py": "bba2bd1a99aedeeda1d0dba493714b88b566de4e",
    "requirements-intelligence.txt": "a71262443f096833f5d2e54161cade355872b447",
    "scripts/intelligence_integration_check.py": "13d693c2d85b585101cee452bf9ff3bbac485a69",
    "scripts/intelligence_scale_check.py": "01a19c6744d924c3cf1c19416566abfb7638f4d9",
    "scripts/product_intelligence.py": "b8272e936b0bd079e2f9f0d4a13d2dc1b1eed53d",
    "scripts/product_intelligence.sh": "7813665402e0f8d3c704417191d1e77c5fbba8af",
    "tests/test_certfr_refresh.py": "789fda8ba4e801a6590700828581595870c3a370",
    "tests/test_cpe_acquisition.py": "55e9524e147b7a4ce4815fe3d1a463b145f519f1",
    "tests/test_cpe_documents.py": "4d345441c2cc90a52ce41bb556112cfae0842e1a",
    "tests/test_cpe_lookup.py": "64a1ec735503291a4af400127b7beade115189fd",
    "tests/test_cpe_snapshot.py": "6372648474f596770d57d0c6fb96c46a1244ec0b",
    "tests/test_dependency_assessment.py": "aa0f5895b65f3a81817fd05eff2278671cdc3bee",
    "tests/test_intelligence_cli.py": "47a54ff54a749a8f7a12ce496c8b12b53dcb3be8",
    "tests/test_intelligence_quality.py": "994012d51438fee72f52f30c02dfb0496320d335",
    "tests/test_intelligence_r2.py": "7921aa7bd58c39cd3a6fa003490c55dab917b251"
}
ADDITIONAL={"benchmark/admitted_intelligence.py","tests/test_admitted_intelligence.py",
            "docs/architecture/admitted-intelligence-preview.md"}
PINS={"packaging":"25.0","semantic-version":"2.10.0","packageurl-python":"0.17.6"}
SUITES=("test_cpe_snapshot","test_intelligence_r2","test_intelligence_quality",
        "test_certfr_refresh","test_cpe_lookup","test_cpe_documents",
        "test_dependency_assessment","test_intelligence_cli","test_cpe_acquisition",
        "test_bulk_intelligence","test_vulnerability_catalog",
        "test_dependency_inventory","test_dependency_correlation","test_admitted_intelligence")
SHA=re.compile(r"[0-9a-f]{40}")
MAX_ARCHIVE=32*1024*1024
MAX_FILES=2000
MAX_FILE=4*1024*1024


def require(ok,message):
    if not ok:
        raise ValueError(message)


def validate_candidate(candidate,engine,root=ROOT):
    require(isinstance(candidate,str) and SHA.fullmatch(candidate)
            and isinstance(engine,str) and SHA.fullmatch(engine) and candidate!=engine,
            "Exact distinct candidate and engine commits required")
    parents=git(root,"rev-list","--parents","-n","1",candidate).decode().split()
    require(parents==[candidate,engine],"Candidate must be a single additive child of the current engine")
    raw=git(root,"diff","--no-renames","--name-status","-z",engine,candidate)
    fields=raw.rstrip(b"\0").decode("utf-8").split("\0")
    require(len(fields)%2==0,"Invalid candidate diff")
    rows=list(zip(fields[::2],fields[1::2]))
    expected=set(EXPECTED_BLOBS)|ADDITIONAL
    require(len(rows)==len(expected) and {p for status,p in rows}==expected
            and all(status=="A" for status,p in rows),"Candidate changed unexpected engine paths")
    for path in sorted(expected):
        raw=git(root,"ls-tree","-z",candidate,"--",path)
        require(raw.endswith(b"\0") and raw.count(b"\0")==1,"Invalid candidate path")
        header,name=raw[:-1].split(b"\t",1)
        mode,kind,oid=header.decode("ascii").split()
        require(mode=="100644" and kind=="blob" and SHA.fullmatch(oid)
                and name.decode("utf-8")==path,"Unexpected candidate file mode or identity")
        if path in EXPECTED_BLOBS:
            require(oid==EXPECTED_BLOBS[path],"Collaborator tested blob differs")
    return {"status":"verified_additive_candidate","engine_commit":engine,
            "candidate_commit":candidate,"tested_collaborator_commit":TESTED_REVISION,
            "exact_tested_blobs":len(EXPECTED_BLOBS),"additional_bridge_files":len(ADDITIONAL)}


def materialize(raw,folder):
    require(isinstance(raw,bytes) and 0<len(raw)<=MAX_ARCHIVE,"Archive exceeds budget")
    folder=Path(folder)
    folder.mkdir(mode=0o700)
    seen=set()
    size=0
    count=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as archive:
        for member in archive:
            path=PurePosixPath(member.name)
            require(not path.is_absolute() and path.parts
                    and all(part not in ("",".","..",".git") and "\\" not in part
                            for part in path.parts),"Unsafe archive path")
            key=path.as_posix().casefold()
            require(key not in seen,"Duplicate or case-colliding archive path")
            seen.add(key)
            require(len(seen)<=MAX_FILES and (member.isdir() or member.isfile())
                    and not member.issym() and not member.islnk(),"Unsupported archive member")
            target=folder.joinpath(*path.parts)
            if member.isdir():
                target.mkdir(mode=0o700,parents=True,exist_ok=True)
                continue
            require(0<=member.size<=MAX_FILE,"Archive file exceeds budget")
            count+=1
            size+=member.size
            require(size<=MAX_ARCHIVE,"Expanded archive exceeds budget")
            target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            with archive.extractfile(member) as source,target.open("xb") as output:
                data=source.read(MAX_FILE+1)
                require(len(data)==member.size,"Archive file size mismatch")
                output.write(data)
            target.chmod(0o600)
    return {"files":count,"bytes":size}


def verify_materialized(stage,candidate,root=ROOT):
    """Git archive can honor attributes: verify all added source bytes again."""
    for path in sorted(set(EXPECTED_BLOBS)|ADDITIONAL):
        data=(stage/path).read_bytes()
        require(len(data)<=MAX_FILE,"Staged file exceeds budget")
        raw=git(root,"ls-tree","-z",candidate,"--",path)
        header,name=raw[:-1].split(b"\t",1)
        _,_,oid=header.decode("ascii").split()
        actual=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data,
                            usedforsecurity=False).hexdigest()
        require(actual==oid and name.decode("utf-8")==path,"Staged source differs from Git blob")
    return len(EXPECTED_BLOBS)+len(ADDITIONAL)


def verify_archive(stage,candidate,root=ROOT):
    """Verify the complete tracked archive, not only the collaborator additions."""
    stage=Path(stage)
    raw=git(root,"ls-tree","-r","-z",candidate)
    require(0<len(raw)<=MAX_ARCHIVE and raw.endswith(b"\0"),"Invalid archive inventory")
    expected={}
    for row in raw[:-1].split(b"\0"):
        header,name=row.split(b"\t",1)
        mode,kind,oid=header.decode("ascii").split()
        path=name.decode("utf-8")
        parts=PurePosixPath(path)
        require(mode in ("100644","100755") and kind=="blob" and SHA.fullmatch(oid)
                and not parts.is_absolute() and all(x not in (".","..",".git") for x in parts.parts)
                and path not in expected,"Unsupported tracked archive path")
        expected[path]=oid
    require(0<len(expected)<=MAX_FILES,"Archive file inventory exceeds budget")
    observed={}
    total=0
    for path in stage.rglob("*"):
        require(not path.is_symlink(),"Archive symlink forbidden")
        if path.is_dir():
            continue
        relative=path.relative_to(stage).as_posix()
        require(path.is_file() and relative in expected and path.stat().st_size<=MAX_FILE,
                "Unexpected staged archive member")
        data=path.read_bytes()
        total+=len(data)
        require(total<=MAX_ARCHIVE,"Archive exceeds byte budget")
        observed[relative]=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data,
                                       usedforsecurity=False).hexdigest()
    require(observed==expected,"Complete staged archive differs from Git")
    return {"files_verified":len(observed),"bytes_verified":total}


def dependencies():
    result={}
    for name,expected in PINS.items():
        try:
            installed=version(name)
        except PackageNotFoundError:
            installed=None
        result[name]={"required":expected,"installed":installed,"matches":installed==expected}
    return result


def child_dependencies(python):
    """Check pins in the interpreter that will actually execute the tests."""
    python=Path(python).absolute()
    require(python.is_file() and os.access(python,os.X_OK),"Executable Python required")
    code="""import json,sys
from importlib.metadata import version,PackageNotFoundError
pins=json.loads(sys.argv[1])
result={}
for name,expected in pins.items():
    try:
        installed=version(name)
    except PackageNotFoundError:
        installed=None
    result[name]={"required":expected,"installed":installed,"matches":installed==expected}
print(json.dumps({"isolated_venv":sys.prefix!=sys.base_prefix,"dependencies":result}))
"""
    with worker_environment():
        raw=subprocess.check_output([str(python),"-I","-c",code,json.dumps(PINS)],
                    cwd=ROOT,stderr=subprocess.DEVNULL,timeout=30)
    require(0<len(raw)<=8192,"Invalid interpreter inventory")
    doc=json.loads(raw)
    require(doc["isolated_venv"] is True and set(doc["dependencies"])==set(PINS),
            "A separate virtual environment is required")
    for name,row in doc["dependencies"].items():
        require(row["required"]==PINS[name] and row["matches"]==(row["installed"]==PINS[name]),
                "Interpreter dependency receipt differs")
    return doc["dependencies"]


def run(folder,candidate,engine,*,consent=False,root=ROOT,python=None):
    require(consent is True,"Explicit local intelligence preview consent required")
    folder=private_dir(folder)
    result={"schema":"appsec.intelligence-preview.v1","status":"incomplete",
            "production_approved":False,"remote_reads":0,"external_writes":0,
            "model_requests":0,"scanner_invocations":0,"archive_downloads":0,
            "phase":"candidate_identity","output":str(folder)}
    try:
        result["candidate"]=validate_candidate(candidate,engine,root)
        result["phase"]="dependency_pins"
        result["dependencies"]=dependencies() if python is None else child_dependencies(python)
        result["separate_interpreter"]=python is not None
        if not all(row["matches"] for row in result["dependencies"].values()):
            result["status"]="dependency_pins_unmet"
            return result
        result["phase"]="isolated_archive"
        raw=git(root,"archive","--format=tar",candidate)
        stage=folder/"source"
        result["archive"]=materialize(raw,stage)
        result["archive"]["candidate_blobs_verified"]=verify_materialized(stage,candidate,root)
        result["phase"]="offline_tests"
        result["suites"]=[]
        with worker_environment():
            env=dict(os.environ,PYTHONPATH=str(stage),PYTHONDONTWRITEBYTECODE="1")
            for suite in SUITES:
                log=folder/(suite+".log")
                print("INTELLIGENCE "+suite,flush=True,file=sys.stderr)
                with log.open("xb") as output:
                    try:
                        code=subprocess.run([sys.executable if python is None else str(Path(python).absolute()),"-m","unittest","discover","-s","tests",
                                             "-p",suite+".py","-v"],cwd=stage,env=env,stdout=output,
                                            stderr=subprocess.STDOUT,timeout=240,check=False).returncode
                    except subprocess.TimeoutExpired:
                        code=124
                require(log.stat().st_size<=4*1024*1024,"Test log exceeds budget")
                body=log.read_text(errors="replace")
                counts=re.findall(r"Ran (\d+) tests? in",body)
                tests=int(counts[-1]) if counts else 0
                passed=code==0 and tests>0 and body.rstrip().endswith("\nOK") and not re.search(r"skipped=",body)
                result["suites"].append({"suite":suite,"tests":tests,"passed":passed,"exit_code":code})
        result["tests_total"]=sum(s["tests"] for s in result["suites"])
        result["suites_passed"]=sum(s["passed"] for s in result["suites"])
        result["suites_total"]=len(SUITES)
        require(all(s["passed"] for s in result["suites"]),"Intelligence tests incomplete")
        require(validate_candidate(candidate,engine,root)==result["candidate"],"Candidate identity changed")
        result["status"]="verified_offline_preview"
        result["phase"]="completed"
        result["limitations"]=["not_integrated_into_active_engine","no_full_official_feed_acceptance",
                               "no_live_private_assessment","no_production_approval"]
    except Exception as exc:
        result["reason"]=type(exc).__name__
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--candidate",required=True)
    p.add_argument("--engine",required=True)
    p.add_argument("--python",type=Path,help="Separate virtual environment Python executable")
    p.add_argument("--authorize-intelligence-preview",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    try:
        from benchmark.product_operational import STATE
        folder=Path(tempfile.mkdtemp(prefix="intelligence-preview-",dir=private_dir(STATE)))
        r=run(folder,a.candidate,a.engine,consent=a.authorize_intelligence_preview,python=a.python)
        with (folder/"receipt.json").open("x") as f:
            json.dump(r,f,indent=2)
    except Exception as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="verified_offline_preview" else 2


if __name__=="__main__":
    raise SystemExit(main())
