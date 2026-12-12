"""Build a private, deterministic source delivery from a reviewed Git commit."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from app.course_admission import PUBLIC_INPUTS
from app.dojo_release_prepare import local_prefix
from app.operational_scan import environment

ROOT = Path(__file__).resolve().parents[1]
REVISION = re.compile(r"[0-9a-f]{40}")
IMAGE = re.compile(r"sha256:[0-9a-f]{64}")
FILES = (
    *PUBLIC_INPUTS, "docs/course/public-baseline.json", "docs/course/requirements-mcp-linux312.txt",
    "benchmark/course_demo.py", "benchmark/course_worker.py",
    "requirements-course.txt", "requirements-intelligence.txt", "requirements-telemetry.txt",
    "requirements-release.txt", "requirements-release-constraints.txt",
    "scripts/rc_vps_smoke.sh", "scripts/rc_vps_remote.sh", "scripts/rc_vps_diagnose.sh",
    "benchmark/rc_delivery.py", "benchmark/rc_deployment_smoke.py",
    "benchmark/release_rehearsal.py", "benchmark/verify_private_pr.py",
    "benchmark/rc_blind_evaluation.py", "benchmark/rc_guided_demo.py",
    "benchmark/rc_scorecard.py", "benchmark/rc_team_rollback.py",
    "demo/evaluation/rules/weak-digest.yml", "demo/evaluation/rules/weak-digest.java",
)
TREES = ("app", "deploy", "docs/release")
FRONTEND_TREES = ("frontend", "docs/frontend")
FRONTEND_SUFFIXES = {".css", ".html", ".json", ".md", ".mjs", ".py", ".ts", ".tsx", ".yaml"}
APP_SUFFIXES = {".py", ".java", ".html", ".sh", ".rego", ".xml", ".yml", ".scanners"}


def payload(root, revision):
    if not REVISION.fullmatch(revision):
        raise ValueError("Full reviewed revision required")
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args],
                                       env=environment(), timeout=25)
    if git("rev-parse", revision+"^{commit}").decode().strip() != revision:
        raise ValueError("Expected exact commit")
    frontend = FRONTEND_TREES if git("ls-tree", revision, "--", "frontend").strip() else ()
    raw = git("archive", "--format=tar", revision, "--", *TREES, *frontend, *FILES)
    if len(raw) > 32*1024*1024:
        raise ValueError("Source archive exceeds budget")
    result = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for item in archive:
            if item.isdir():
                continue
            path = Path(item.name)
            if item.name in FILES:
                allowed = True
            elif item.name.startswith(("app/", "deploy/")):
                allowed = path.suffix in APP_SUFFIXES or path.name == "Dockerfile"
            elif frontend and item.name.startswith(("frontend/", "docs/frontend/")):
                allowed = ("node_modules" not in path.parts and path.suffix in FRONTEND_SUFFIXES
                           or item.name == "frontend/src/assets/auth-landscape.png")
            else:
                allowed = item.name.startswith("docs/release/") and path.suffix in {".md", ".example"}
            if (not allowed or not item.isfile() or path.is_absolute() or
                    any(part.startswith(".") for part in path.parts) or item.name in result):
                raise ValueError("Unexpected source bundle member")
            result[item.name] = (0o755 if item.mode & 0o111 else 0o644, archive.extractfile(item).read())
    if not set(FILES) <= result.keys() or "docs/release/INSTALL.md" not in result:
        raise ValueError("Required delivery files missing")
    return result


def inventory(image, revision):
    if not IMAGE.fullmatch(image):
        raise ValueError("Exact local image ID required")
    prefix = local_prefix()
    env = environment()
    raw = subprocess.check_output([*prefix, "image", "inspect", image], env=env, timeout=20)
    data, = json.loads(raw)
    if (data["Id"] != image or (data["Config"].get("Labels") or {}).get(
            "org.opencontainers.image.revision") != revision):
        raise ValueError("Inspected image is not bound to the requested release")
    # Use the existing local image source. Do not resolve a tag or enable enrichment.
    env["DOCKER_HOST"] = prefix[-1]
    env["SYFT_CHECK_FOR_APP_UPDATE"] = "false"
    with TemporaryDirectory(prefix="penguin-sbom-") as folder:
        config = Path(folder) / "syft.yaml"
        config.write_text("check-for-app-update: false\n", encoding="utf-8")
        destination = Path(folder) / "image.cdx.json"
        subprocess.run(["syft", "-c", str(config), "scan", "--from", "docker", image,
                        "-o", f"cyclonedx-json={destination}"],
                       env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True, timeout=180)
        if not 0 < destination.stat().st_size <= 16*1024*1024:
            raise ValueError("SBOM exceeds budget")
        doc = json.loads(destination.read_bytes())
    if doc.get("bomFormat") != "CycloneDX" or not doc.get("components"):
        raise ValueError("Expected a populated image inventory")
    doc.pop("serialNumber", None)
    doc["metadata"].pop("timestamp", None)
    return canonical(doc),len(doc["components"])


WORKER_PROBE = """import importlib.metadata as metadata
import json, platform, re
rows={}
for dist in metadata.distributions():
    name=dist.metadata.get("Name")
    version=dist.version
    if not name or not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}",name) or not re.fullmatch(r"[A-Za-z0-9_.!+-]{1,120}", version):
        raise ValueError("Unexpected package metadata")
    key=re.sub(r"[-_.]+","-",name.lower())
    if key in rows:
        raise ValueError("Ambiguous distribution metadata")
    expression=dist.metadata.get("License-Expression")
    if expression and not re.fullmatch(r"[A-Za-z0-9 .+()\\-]{1,180}",expression):
        expression=None
    classifiers=[value for value in dist.metadata.get_all("Classifier",[]) if value.startswith("License ::")]
    rows[key]={"name":name,"version":version,"spdx_expression":expression,
               "reported_license_classifiers":sorted(set(classifiers))}
print(json.dumps({"schema":"penguin.worker-inventory.v1","python":platform.python_version(),
                  "platform":platform.system(),"machine":platform.machine(),
                  "packages":[rows[key] for key in sorted(rows)]}))
"""


def worker_inventory(executable):
    require_executable=Path(executable)
    if not require_executable.is_absolute():
        raise ValueError("Absolute trusted worker interpreter required")
    doc=json.loads(subprocess.check_output([str(require_executable),"-I","-B","-c",WORKER_PROBE],
                                          env=environment(),timeout=25))
    if (not isinstance(doc["packages"],list) or not 1<=len(doc["packages"])<=256
            or not doc["python"].startswith("3.12.")):
        raise ValueError("Expected the reviewed Python 3.12 worker environment")
    return canonical(doc)


def canonical(doc):
    return (json.dumps(doc, sort_keys=True, indent=2)+"\n").encode()


def write_bundle(output, content, revision, image, sbom, packages, worker=None, mcp=None):
    content = dict(content, **{"inventory/image.cdx.json": (0o644, sbom)})
    if worker is not None:
        content["inventory/worker-python.json"] = (0o644, worker)
    if mcp is not None:
        content["inventory/mcp-python.json"] = (0o644, mcp)
    manifest = {"schema":"appsec.delivery.v1", "source_revision":revision, "local_image_id":image,
                "sbom_components":packages, "worker_inventory_included":worker is not None,
                "mcp_inventory_included":mcp is not None,
                "production_approved":False, "redistribution_approved":False,
                "files":[{"path":name,"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}
                         for name, (_,data) in sorted(content.items())]}
    content["manifest.json"] = (0o644, canonical(manifest))
    with output.open("xb") as file, gzip.GzipFile(fileobj=file, mode="wb", filename="", mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
            for name, (mode,data) in sorted(content.items()):
                member = tarfile.TarInfo(name)
                member.size, member.mode = len(data), mode
                archive.addfile(member, io.BytesIO(data))
    return {"source_revision":revision, "local_image_id":image, "sbom_components":packages,
            "files":len(content), "bundle_sha256":hashlib.sha256(output.read_bytes()).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--worker-python", type=Path,
                        help="Trusted Python 3.12 worker venv to inventory independently")
    parser.add_argument("--mcp-python", type=Path, help="Separate trusted Python 3.12 MCP environment")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        content=payload(ROOT,args.revision)
        sbom,count=inventory(args.image,args.revision)
        worker=worker_inventory(args.worker_python) if args.worker_python else None
        mcp=worker_inventory(args.mcp_python) if args.mcp_python else None
        result=write_bundle(args.output,content,args.revision,args.image,sbom,count,worker,mcp)
        result["worker_inventory_included"]=worker is not None
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as exc:
        print(json.dumps({"status":"incomplete","reason":type(exc).__name__}))
        return 2
    print(json.dumps(result,indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
