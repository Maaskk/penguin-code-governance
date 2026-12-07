"""Validate a deterministic scanner planner's local execution receipts.

The caller trusts the planner and its private workspace; this is not attestation.
"""
import hashlib
import json
from pathlib import Path

ENGINES = ("semgrep", "pmd")
MAX_BYTES = 32 * 1024 * 1024


def validate_receipts(folder, state, contract, read_receipt):
    """Return final parsed artifacts, refusing incomplete or altered runs."""
    folder = Path(folder)
    if (state.get("contract") != contract or contract.get("mode") != "deterministic" or
            state.get("status") != "parsed" or state.get("calls") != 0 or
            state.get("engines") != dict.fromkeys(ENGINES, "parsed")):
        raise ValueError("Incomplete or mismatched scanner execution")
    events = state.get("events", [])
    if not isinstance(events, list) or not 2 <= len(events) <= 4:
        raise ValueError("Invalid scan event budget")
    counts = dict.fromkeys(ENGINES, 0)
    final = {}
    for event in events:
        engine = event.get("engine")
        if event.get("kind") != "scan" or engine not in ENGINES or engine in final:
            raise ValueError("Unexpected scanner event")
        counts[engine] += 1
        name = f"{engine}-{counts[engine]}.sarif"
        if counts[engine] > 2 or event.get("artifact") != name:
            raise ValueError("Invalid scanner attempt identity")
        artifact = folder / name
        sidecar = artifact.with_suffix(".exitcode")
        if any(p.is_symlink() or not p.is_file() for p in (artifact, sidecar)):
            raise ValueError("Missing or unsafe scanner artifact or exit status")
        if sidecar.stat().st_size > 16:
            raise ValueError("Invalid exit status")
        exit_code = sidecar.read_text().strip()
        if not exit_code.isascii() or not exit_code.isdecimal():
            raise ValueError("Invalid exit status")
        receipt = read_receipt(artifact)
        if receipt != event.get("receipt"):
            raise ValueError("Scanner receipt changed")
        with artifact.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES or hashlib.sha256(raw).hexdigest() != receipt.get("sha256"):
            raise ValueError("Scanner bytes changed or exceed budget")
        if receipt["issues"]:
            continue
        if exit_code != "0":
            raise ValueError("Successful receipt requires exit status zero")
        doc = json.loads(raw)
        if not doc.get("runs") or any(not run.get("invocations") or
                any(inv.get("executionSuccessful") is not True for inv in run["invocations"])
                for run in doc["runs"]):
            raise ValueError("Scanner invocation not confirmed")
        final[engine] = artifact
    if counts != state.get("attempts") or set(final) != set(ENGINES):
        raise ValueError("Scanner coverage is incomplete")
    return final, sum(counts.values())
