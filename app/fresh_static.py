"""Pinned wheel runners over the worker's immutable, network-isolated source snapshots."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from urllib.parse import unquote, urlsplit

from .operational_scan import bounded_process, hashfile, materialize, selected_tree, tree
from .review import compare, read_scan


def wheel_runtime(path, *, tool, version, wheel_sha256, rules_sha256, adapter, minimum_files):
    if not path:
        return None
    manifest = Path(path)
    with os.fdopen(os.open(manifest, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or not 0 < info.st_size < 16384):
            raise ValueError("Untrusted scanner runtime manifest")
        raw = source.read(16384)
    data = json.loads(raw)
    if (set(data) != {"version", "wheel_sha256", "archive_sha256", "files"}
            or data["version"] != version or data["wheel_sha256"] != wheel_sha256
            or not re.fullmatch(r"[a-f0-9]{64}", data["archive_sha256"])):
        raise ValueError("Unexpected scanner distribution")
    root = manifest.parent.resolve(strict=True)
    files = data["files"]
    if not isinstance(files, dict) or f"bin/{tool}" not in files or not minimum_files <= len(files) <= 64:
        raise ValueError("Incomplete scanner runtime")
    for relative, expected in files.items():
        name = Path(relative)
        candidate = root / name
        if (name.is_absolute() or ".." in name.parts or candidate.resolve(strict=True) != candidate
                or not candidate.is_file() or not re.fullmatch(r"[a-f0-9]{64}", expected)
                or candidate.stat().st_uid != 0 or candidate.stat().st_mode & 0o022
                or hashfile(candidate) != expected):
            raise ValueError("Scanner runtime digest mismatch")
    return dict(binary=str(root / "bin" / tool), runtime_sha256=hashlib.sha256(raw).hexdigest(),
                rules_sha256=rules_sha256, adapter_sha256=hashlib.sha256(adapter.read_bytes() + Path(__file__).read_bytes()).hexdigest(),
                version=version)


def scan(item, config, folder, check, restricted, *, tool, driver, version_key, rules_sha256, command):
    if set(item["paths"]) & restricted or rules_sha256 != config["rules_sha256"]:
        raise ValueError("Scope or scanner policy integrity check failed")
    manifests, receipts = {}, {}
    for side in ("base", "head"):
        check()
        git, rows = tree(item["checkout"], item[side])
        selected, omitted = selected_tree({p: rows[p] for p in item["paths"] if p in rows}, restricted)
        if not selected or omitted:
            raise ValueError("No complete approved scanner input")
        with tempfile.TemporaryDirectory(prefix=tool + "-source-") as temporary:
            root = Path(temporary) / "selected"
            manifests[side] = materialize(git, selected, root)
            raw = folder / f"{side}-{tool}-native.sarif"
            destination = folder / f"{side}-{tool}.sarif"
            exit_code = bounded_process(
                command(config, sorted(selected)),
                raw, timeout=90, check=check, cwd=root, home=Path(temporary),
            )
            if exit_code != 0:
                raise ValueError("Scanner returned an error")
            report = json.loads(raw.read_bytes())
            for run in report["runs"]:
                identity = run["tool"]["driver"]
                if identity.get("name") != driver or identity.get(version_key) != config["version"]:
                    raise ValueError("Unexpected scanner version")
                for result in run["results"]:
                    for location in result["locations"]:
                        artifact = location["physicalLocation"]["artifactLocation"]
                        uri = urlsplit(artifact["uri"])
                        if uri.scheme not in ("", "file") or uri.netloc or uri.query or uri.fragment:
                            raise ValueError("Unexpected scanner URI")
                        reported = Path(unquote(uri.path))
                        relative = reported.relative_to(root).as_posix() if reported.is_absolute() else reported.as_posix()
                        if relative not in selected:
                            raise ValueError("Scanner output location outside enrolled scope")
                        artifact["uri"] = relative
            destination.write_text(json.dumps(report, separators=(",", ":")), encoding="utf-8")
            observations, receipt = read_scan(destination)
            if receipt["issues"] or any(row["file"] not in selected for row in observations):
                raise ValueError("Scanner receipt could not be validated")
            receipts[side] = dict(origin="worker_execution", version=config["version"], exit_code=exit_code,
                                  native_sha256=hashfile(raw), runtime_sha256=config["runtime_sha256"],
                                  configuration_sha256=config["rules_sha256"],
                                  adapter_sha256=config["adapter_sha256"], artifact=receipt)
    coverage = {}
    tools, findings = compare(folder, [tool], coverage)
    if tools != {tool: "complete"}:
        raise ValueError("Scanner revision comparison incomplete")
    report = dict(repo=item["repo"], commit=item["head"], title=f"Fresh {tool.title()} audit of enrolled files",
                  tools=tools, findings=findings, coverage=coverage)
    return report, dict(scanners={tool: receipts}, source_manifest=manifests, base=item["base"],
                        head=item["head"], scope="operator_selected_tracked_source_files")
