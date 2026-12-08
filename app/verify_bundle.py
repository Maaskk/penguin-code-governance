"""Verify references in a CI report against the exact SARIF bytes in its artifact."""
import collections
import hashlib
import json
import re
from pathlib import Path
import sys
import tempfile
import zipfile

if __package__:
    from .review import read_scan
    from .secret_restrictions import validate_secret_sarif,validate_secret_row
    from .dependency_inventory import FILES, project, validate_inventory
else:
    from review import read_scan
    from secret_restrictions import validate_secret_sarif,validate_secret_row
    from dependency_inventory import FILES, project, validate_inventory

MAX_RAW = 32 * 1024 * 1024
MAX_TOTAL = 256 * 1024 * 1024


def verify_inventory(archive, sizes, inventory):
    validate_inventory(inventory)
    payloads = {}
    for kind, name in FILES.items():
        path = "evidence/" + name
        exit_path = "evidence/" + str(Path(name).with_suffix(".exitcode"))
        if path not in sizes:
            payloads[kind] = (None, 1)
            continue
        if sizes[path] > MAX_RAW or exit_path not in sizes or sizes[exit_path] > 8:
            raise ValueError("Missing or oversized dependency evidence")
        raw = archive.read(path)
        status = archive.read(exit_path).strip()
        if not re.fullmatch(rb"[0-9]{1,3}", status):
            raise ValueError("Invalid dependency process receipt")
        payloads[kind] = (raw, int(status))
    if project(payloads) != inventory:
        raise ValueError("Dependency projection differs from raw artifacts")


def verify(archive, report):
    if "coverage" not in report:
        if "dependency_inventory" in report or any(i.filename.startswith("evidence/") for i in archive.infolist()):
            raise ValueError("Coverage removed from evidence bundle")
        return "legacy: no SARIF receipts"
    files = archive.infolist()
    if len(files) > 256 or len({i.filename for i in files}) != len(files):
        raise ValueError("Ambiguous or excessive artifact entries")
    sizes = {i.filename:i.file_size for i in files}
    if sum(sizes.values()) > MAX_TOTAL:
        raise ValueError("Artifact exceeds size budget")
    if "dependency_inventory" in report:
        verify_inventory(archive, sizes, report["dependency_inventory"])
    elif "evidence/head-trivy.native.json" in sizes or "evidence/dependencies.cdx.exitcode" in sizes:
        raise ValueError("Dependency projection removed from artifact")
    coverage = report["coverage"]
    tools = report["tools"]
    if "gitleaks" in tools:
        allowed={"report.json",*(f"evidence/{side}-gitleaks.{ext}" for side in ("base","head") for ext in ("sarif","exitcode"))}
        if tools!={"gitleaks":"incomplete"} or not set(sizes)<=allowed or "dependency_inventory" in report:
            raise ValueError("Restricted secret bundle must remain separate")
    if not 0 < len(tools) <= 16 or set(coverage) != set(tools):
        raise ValueError("Missing scanner coverage")
    by_tool = collections.defaultdict(list)
    for row in report["findings"]:
        if row["tool"] not in tools:
            raise ValueError("Unknown scanner")
        if row["tool"]=="gitleaks":
            validate_secret_row(row)
        by_tool[row["tool"]].append(row)
    for tool in tools:
        if not re.fullmatch(r"[a-z0-9_-]{1,48}", tool) or set(coverage[tool]) != {"head", "base"}:
            raise ValueError("Invalid scanner identity")
        partial = False
        scanned = {}
        for side in ("head", "base"):
            receipt = coverage[tool][side]
            path = f"evidence/{side}-{tool}.sarif"
            partial |= bool(receipt["issues"])
            if path not in sizes:
                if receipt["sha256"] is not None or "missing_artifact" not in receipt["issues"] or (side == "head" and by_tool[tool]):
                    raise ValueError("Required evidence absent")
                continue
            if sizes[path] > MAX_RAW:
                raise ValueError("SARIF exceeds verification budget")
            data = archive.read(path)
            if tool=="gitleaks":
                validate_secret_sarif(json.loads(data))
            digest = hashlib.sha256(data).hexdigest()
            if receipt["sha256"] != digest:
                raise ValueError("Raw evidence digest mismatch")
            exit_path = path.removesuffix(".sarif") + ".exitcode"
            if exit_path not in sizes or sizes[exit_path] > 8:
                raise ValueError("Missing or invalid process receipt")
            exit_status = archive.read(exit_path)
            # Recompute coverage on both sides. Never trust a claimed clean baseline.
            with tempfile.TemporaryDirectory() as temp:
                local = Path(temp)/"report.sarif"
                local.write_bytes(data)
                local.with_suffix(".exitcode").write_bytes(exit_status)
                observations, observed_receipt = read_scan(local)
                if observed_receipt != receipt:
                    raise ValueError("Scanner receipt differs from raw evidence")
            scanned[side] = observations
            if side == "head":
                originals = [{k:v for k,v in row.items() if k not in ("tool","state")} for row in by_tool[tool]]
                if collections.Counter(json.dumps(x, sort_keys=True) for x in originals) != collections.Counter(json.dumps(x, sort_keys=True) for x in observations):
                    raise ValueError("Normalized head observations differ from scanner records")
            abnormal = exit_status.strip() != b"0"
            if abnormal != ("scanner_exit" in receipt["issues"]):
                raise ValueError("Conflicting process outcome")
            if side == "base" or (receipt["issues"] and not by_tool[tool]):
                continue
            document = json.loads(data)
            expected = set()
            if not receipt["issues"]:
                for ri, run in enumerate(document["runs"]):
                    for ix, result in enumerate(run["results"]):
                        positions = result.get("locations") or []
                        for loc in (range(len(positions)) if positions else [None]):
                            expected.add((ri, ix, loc))
            seen = set()
            for row in by_tool[tool]:
                match = re.fullmatch(digest + r"#/runs/([0-9]+)/results/([0-9]+)", row["source_ref"])
                if not match:
                    raise ValueError("Unbound observation")
                ri, ix = map(int, match.groups())
                result = document["runs"][ri]["results"][ix]
                pos = row["location_index"]
                if pos is None:
                    if result.get("locations"):
                        raise ValueError("Missing location reference")
                    loc = {}
                else:
                    if type(pos) is not int or pos < 0:
                        raise ValueError("Invalid location index")
                    loc = result["locations"][pos].get("physicalLocation", {})
                uri = loc.get("artifactLocation", {}).get("uri", "(unspecified)")
                fields = (result["message"]["text"], loc.get("region", {}).get("startLine",0),
                          uri.removeprefix("file:///src/").removeprefix("/src/").removeprefix("./"))
                if fields != tuple(row[k] for k in ("message","line","file")) or (ri,ix,pos) in seen:
                    raise ValueError("Observation differs from raw evidence or is repeated")
                seen.add((ri,ix,pos))
            if not receipt["issues"] and seen != expected:
                raise ValueError("Complete head omitted observations")
        # Recompute the comparison as well as raw observation identity.
        from collections import Counter
        if __package__:
            from .review import identity
        else:
            from review import identity
        prior = Counter(map(identity, scanned.get("base", [])))
        expected_states = Counter()
        for row in scanned.get("head", []):
            key = identity(row)
            if coverage[tool]["base"]["issues"]:
                state = "Baseline unavailable"
            else:
                state = "Existing" if prior[key] else "New"
                if prior[key]:
                    prior[key] -= 1
            expected_states[(row["source_ref"], row["location_index"], state)] += 1
        if expected_states != Counter((row["source_ref"], row["location_index"], row["state"]) for row in by_tool[tool]):
            raise ValueError("Comparison state differs from raw baseline")
        if tool=="gitleaks" and tools[tool]!="incomplete":
            raise ValueError("Restricted secret coverage cannot be complete")
        if tools[tool] != ("incomplete" if partial else "complete"):
            raise ValueError("Coverage status conflicts with receipts")
    return "verified: artifact identity and observation references"


if __name__ == "__main__":
    with zipfile.ZipFile(sys.argv[1]) as archive:
        info = archive.getinfo("report.json")
        if info.file_size > 7_500_000:
            raise ValueError("Report too large")
        print(verify(archive, json.loads(archive.read(info))))
