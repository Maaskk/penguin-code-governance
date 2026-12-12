"""Native PMD against only operator-selected, immutable Git blobs."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from urllib.parse import unquote, urlsplit

from .audit_repository import _entry
from .operational_scan import ROOT, bounded_process, hashfile, materialize, selected_tree, tree
from .review import compare, read_scan

VERSION = "7.10.0"
RULES = ROOT / "pmd-product.xml"


def catalog(config, check):
    if not config:
        return []
    source = Path(config)
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid not in {0, os.geteuid()}
                or metadata.st_mode & 0o022 or metadata.st_size > 65536):
            raise ValueError("Untrusted PMD configuration")
        config = json.load(stream)
    runtime = Path(config["runtime"])
    runner = runtime / "lib"
    checksums = config["jars"]
    if (not runtime.is_absolute() or runtime.is_symlink() or runner.is_symlink()
            or not checksums or set(checksums) != {p.name for p in runner.iterdir()}
            or not 1 <= len(checksums) <= 128):
        raise ValueError("Unexpected PMD runtime")
    hash_source = hashlib.sha256()
    for name, expected in sorted(checksums.items()):
        check()
        jar = runner / name
        if (not re.fullmatch(r"[A-Za-z0-9._-]+\.jar", name) or jar.is_symlink()
                or not jar.is_file() or jar.stat().st_mode & 0o022 or hashfile(jar) != expected):
            raise ValueError("PMD runtime digest mismatch")
        hash_source.update(bytes.fromhex(expected))
    entries = []
    for item in config["entries"]:
        if set(item) != {"repo_id", "run", "repo", "checkout", "head", "base", "paths"}:
            raise ValueError("Unexpected scoped PMD entry")
        if (type(item["repo_id"]) is not int or item["repo_id"] <= 0
                or not isinstance(item["run"], str) or not re.fullmatch(r"[a-f0-9]{20,64}", item["run"])):
            raise ValueError("Invalid enrolled identity")
        _entry({**{k: item[k] for k in ("repo", "checkout", "head", "base", "paths")}, "bandit_image": None})
        suffixes = {Path(path).suffix for path in item["paths"]}
        if item["base"] == item["head"] or suffixes not in ({".java"}, {".py"}):
            raise ValueError("Distinct approved revisions with one supported language required")
        identifier = hashlib.sha256(f'{item["repo_id"]}:{item["base"]}:{item["head"]}'.encode()).hexdigest()[:32]
        entries.append(dict(item, id=identifier, version=VERSION, runtime=str(runner),
                            runtime_sha256=hash_source.hexdigest(), rules_sha256=hashfile(RULES)))
    if len(entries) > 64 or len({item["id"] for item in entries}) != len(entries):
        raise ValueError("Invalid PMD enrollment catalog")
    return entries


def scan(item, folder, check, restricted):
    if set(item["paths"]) & restricted or hashfile(RULES) != item["rules_sha256"]:
        raise ValueError("Scope or PMD policy integrity check failed")
    scopes = {}
    receipts = {}
    for side in ("base", "head"):
        check()
        git, rows = tree(item["checkout"], item[side])
        selected, omitted = selected_tree({p: rows[p] for p in item["paths"] if p in rows}, restricted)
        if not selected or omitted:
            raise ValueError("No complete approved Java input")
        with tempfile.TemporaryDirectory(prefix="pmd-source-") as temporary:
            root = Path(temporary) / "selected"
            scopes[side] = materialize(git, selected, root)
            raw = folder / (side + "-pmd-native.sarif")
            destination = folder / (side + "-pmd.sarif")
            command = ["/usr/bin/java", "-Xms32m", "-Xmx192m", "-XX:ActiveProcessorCount=2",
                       "-cp", item["runtime"] + "/*", "net.sourceforge.pmd.cli.PmdCli",
                       "check", "-d", str(root), "-R", str(RULES), "-f", "sarif",
                       "--no-progress", "--no-cache", "--threads", "1", "--no-fail-on-violation"]
            exit_code = bounded_process(command, raw, timeout=90, check=check)
            if exit_code != 0:
                raise ValueError("PMD returned a scanner error")
            report = json.loads(raw.read_bytes())
            for run in report["runs"]:
                driver = run["tool"]["driver"]
                if (driver.get("name") != "PMD" or driver.get("version") != VERSION):
                    raise ValueError("Unexpected PMD version")
                for result in run["results"]:
                    for location in result["locations"]:
                        artifact = location["physicalLocation"]["artifactLocation"]
                        uri = urlsplit(artifact["uri"])
                        if uri.scheme not in ("", "file") or uri.netloc or uri.query or uri.fragment:
                            raise ValueError("Unexpected PMD URI")
                        reported = Path(unquote(uri.path))
                        relative = reported.relative_to(root).as_posix() if reported.is_absolute() else reported.as_posix()
                        if relative not in selected:
                            raise ValueError("PMD output location outside enrolled scope")
                        artifact["uri"] = relative
            destination.write_text(json.dumps(report, separators=(",", ":")), encoding="utf-8")
            rows, receipt = read_scan(destination)
            if receipt["issues"] or any(row["file"] not in selected for row in rows):
                raise ValueError("PMD receipt could not be validated")
            receipts[side] = dict(origin="worker_execution", version=VERSION, exit_code=exit_code,
                                  native_sha256=hashfile(raw), runtime_sha256=item["runtime_sha256"],
                                  configuration_sha256=item["rules_sha256"], artifact=receipt)
    coverage = {}
    tools, findings = compare(folder, ["pmd"], coverage)
    if tools != {"pmd": "complete"}:
        raise ValueError("PMD revision comparison incomplete")
    report = dict(repo=item["repo"], commit=item["head"], title="Fresh PMD audit of enrolled Java files",
                  tools=tools, findings=findings, coverage=coverage)
    return report, dict(scanners={"pmd": receipts}, source_manifest=scopes, base=item["base"],
                        head=item["head"], scope="operator_selected_tracked_source_files")


def verify(folder, collected, tool="pmd"):
    receipts = collected["scanners"][tool]
    if set(receipts) != {"base", "head"}:
        raise ValueError("Both fresh scanner receipts are required")
    for side, receipt in receipts.items():
        native = folder / f"{side}-{tool}-native.sarif"
        normalized = folder / f"{side}-{tool}.sarif"
        if (native.is_symlink() or normalized.is_symlink()
                or hashfile(native) != receipt["native_sha256"]
                or hashfile(normalized) != receipt["artifact"]["sha256"]):
            raise ValueError("Fresh scanner artifact integrity failure")
