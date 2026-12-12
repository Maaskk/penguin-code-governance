"""Network-isolated Semgrep over the published classroom revision pair."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from urllib.parse import unquote, urlsplit

from .operational_scan import ROOT, bounded_process, hashfile, materialize, selected_tree, tree
from .review import compare, read_scan

VERSION = "1.188.0"
RULES = ROOT / "rules.yml"
WHEEL_SHA256 = "3f735055464fd2d3737b479d4e965d47e93803c59c872678efce552e84c69d9f"


def runtime(path):
    if not path:
        return None
    manifest = Path(path)
    with os.fdopen(os.open(manifest, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or not 0 < info.st_size < 16384):
            raise ValueError("Untrusted Semgrep runtime manifest")
        raw = source.read(16384)
    data = json.loads(raw)
    if (set(data) != {"version", "wheel_sha256", "archive_sha256", "files"}
            or data["version"] != VERSION or data["wheel_sha256"] != WHEEL_SHA256
            or not re.fullmatch(r"[a-f0-9]{64}", data["archive_sha256"])):
        raise ValueError("Unexpected Semgrep distribution")
    root = manifest.parent.resolve(strict=True)
    files = data["files"]
    if not isinstance(files, dict) or "bin/semgrep" not in files or not 2 <= len(files) <= 64:
        raise ValueError("Incomplete Semgrep runtime")
    for relative, expected in files.items():
        name = Path(relative)
        candidate = root / name
        if (name.is_absolute() or ".." in name.parts or candidate.resolve(strict=True) != candidate
                or not candidate.is_file() or not re.fullmatch(r"[a-f0-9]{64}", expected)
                or candidate.stat().st_uid != 0 or candidate.stat().st_mode & 0o022
                or hashfile(candidate) != expected):
            raise ValueError("Semgrep runtime digest mismatch")
    return dict(binary=str(root / "bin/semgrep"), runtime_sha256=hashlib.sha256(raw).hexdigest(),
                rules_sha256=hashfile(RULES), adapter_sha256=hashfile(Path(__file__)), version=VERSION)


def scan(item, config, folder, check, restricted):
    if set(item["paths"]) & restricted or hashfile(RULES) != config["rules_sha256"]:
        raise ValueError("Scope or Semgrep policy integrity check failed")
    manifests, receipts = {}, {}
    for side in ("base", "head"):
        check()
        git, rows = tree(item["checkout"], item[side])
        selected, omitted = selected_tree({p: rows[p] for p in item["paths"] if p in rows}, restricted)
        if not selected or omitted:
            raise ValueError("No complete approved Semgrep input")
        with tempfile.TemporaryDirectory(prefix="semgrep-source-") as temporary:
            root = Path(temporary) / "selected"
            manifests[side] = materialize(git, selected, root)
            raw = folder / (side + "-semgrep-native.sarif")
            destination = folder / (side + "-semgrep.sarif")
            exit_code = bounded_process(
                [config["binary"], "scan", "--metrics=off", "--disable-version-check", "--no-git-ignore",
                 "--strict", "--no-rewrite-rule-ids", "--jobs", "1", "--max-memory", "192",
                 "--timeout", "10", "--max-target-bytes", "2097152",
                 "--config", str(RULES), "--sarif", "."],
                raw, timeout=90, check=check, cwd=root, home=Path(temporary),
            )
            if exit_code != 0:
                raise ValueError("Semgrep returned a scanner error")
            report = json.loads(raw.read_bytes())
            for run in report["runs"]:
                driver = run["tool"]["driver"]
                if driver.get("name") != "Semgrep OSS" or driver.get("semanticVersion") != VERSION:
                    raise ValueError("Unexpected Semgrep version")
                for result in run["results"]:
                    for location in result["locations"]:
                        artifact = location["physicalLocation"]["artifactLocation"]
                        uri = urlsplit(artifact["uri"])
                        if uri.scheme not in ("", "file") or uri.netloc or uri.query or uri.fragment:
                            raise ValueError("Unexpected Semgrep URI")
                        reported = Path(unquote(uri.path))
                        relative = reported.relative_to(root).as_posix() if reported.is_absolute() else reported.as_posix()
                        if relative not in selected:
                            raise ValueError("Semgrep output location outside enrolled scope")
                        artifact["uri"] = relative
            destination.write_text(json.dumps(report, separators=(",", ":")), encoding="utf-8")
            observations, receipt = read_scan(destination)
            if receipt["issues"] or any(row["file"] not in selected for row in observations):
                raise ValueError("Semgrep receipt could not be validated")
            receipts[side] = dict(origin="worker_execution", version=VERSION, exit_code=exit_code,
                                  native_sha256=hashfile(raw), runtime_sha256=config["runtime_sha256"],
                                  configuration_sha256=config["rules_sha256"],
                                  adapter_sha256=config["adapter_sha256"], artifact=receipt)
    coverage = {}
    tools, findings = compare(folder, ["semgrep"], coverage)
    if tools != {"semgrep": "complete"}:
        raise ValueError("Semgrep revision comparison incomplete")
    report = dict(repo=item["repo"], commit=item["head"], title="Fresh Semgrep audit of enrolled files",
                  tools=tools, findings=findings, coverage=coverage)
    return report, dict(scanners={"semgrep": receipts}, source_manifest=manifests, base=item["base"],
                        head=item["head"], scope="operator_selected_tracked_source_files")
