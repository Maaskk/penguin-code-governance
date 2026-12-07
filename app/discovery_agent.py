"""Bounded public-corpus discovery controller, with source-bound evidence.

Trusted caller supplies an authorized manifest. Decisions select capabilities,
never paths or source text. This is a local control, not a vulnerability verdict.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from .digest_discovery import discover

MAX_FILES = 100
MAX_CITATIONS = 64
MAX_ROWS = 2048
MAX_BYTES = 256 * 1024


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _snapshot(folder, manifest, destination):
    if not 1 <= len(manifest) <= MAX_FILES:
        raise ValueError("Invalid discovery scope size")
    files = {}
    for entry in manifest:
        name, expected = entry["file"], entry["sha256"]
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_$.-]{1,200}\.java", name)
                or name in files or not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected)):
            raise ValueError("Invalid discovery source identity")
        path = Path(folder) / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("Expected regular source file")
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES or digest(raw) != expected or b"\0" in raw:
            raise ValueError("Discovery source digest or size mismatch")
        raw.decode("utf-8")
        (destination / name).write_bytes(raw)
        files[name] = expected
    return files


def _cite(folder, files, row):
    with (folder / row["file"]).open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES or digest(raw) != files[row["file"]]:
        raise ValueError("Source changed during evidence lookup")
    lines = raw.decode("utf-8").split("\n")
    if lines[-1] == "":
        lines.pop()
    line = row["line"]
    if type(line) is not int or not 1 <= line <= len(lines):
        raise ValueError("Discovery line outside source")
    start = max(1, line - 2)
    end = min(len(lines), line + 2)
    text = "\n".join(lines[start-1:end])
    if len(text.encode()) > 8192:
        raise ValueError("Evidence exceeds byte budget")
    item = dict(file=row["file"], sha256=files[row["file"]], start=start, end=end, text=text)
    item["id"] = digest(json.dumps(item, sort_keys=True, ensure_ascii=True).encode())
    return item


def run_discovery(folder, manifest, *, mode="deterministic", choose=None, citation_budget=MAX_CITATIONS):
    if (mode not in ("deterministic", "scripted_fixture") or (choose is not None) != (mode == "scripted_fixture")
            or type(citation_budget) is not int or not 1 <= citation_budget <= MAX_CITATIONS):
        raise ValueError("Invalid discovery execution policy")
    result = dict(mode=mode, review_required=True, model_attempts=0, status="needs_review",
                  events=[], candidates=[], citations=[], discovered=False, counts={})
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        files = _snapshot(folder, manifest, root)
        result["scope_sha256"] = digest(json.dumps(files, sort_keys=True).encode())
        completed = set()
        remaining = citation_budget
        for step in range(1, 5):
            allowed = ["stop"]
            if not result["discovered"] and "discover" not in completed:
                allowed.insert(0, "discover")
            elif result["discovered"] and remaining:
                for status, tool in (("weak_literal", "collect_weak"), ("unresolved", "collect_unresolved")):
                    if result["counts"].get(status, 0) and tool not in completed:
                        allowed.insert(len(allowed)-1, tool)
            view = {"allowed": list(allowed), "counts": dict(result["counts"]),
                    "remaining_citations": remaining, "completed": sorted(completed)}
            try:
                action = choose(view) if choose else allowed[0]
            except Exception:
                action = None
            if not isinstance(action, str) or action not in allowed:
                result["events"].append(dict(step=step, event="decision_invalid"))
                break
            result["events"].append(dict(step=step, event="tool_selected" if action != "stop" else "review_requested", action=action))
            if action == "stop":
                break
            completed.add(action)
            if action == "discover":
                try:
                    rows = discover(root, [{"file": n, "sha256": h} for n, h in files.items()])
                    if len(rows) > MAX_ROWS:
                        raise ValueError("Discovery row budget exceeded")
                    result["counts"] = dict(Counter(r["status"] for r in rows))
                    result["candidates"] = [dict(r, evidence_status="not_collected", citation_id=None)
                                             for r in rows if r["status"] != "outside_weak_list"]
                    result["discovered"] = True
                    result["events"].append(dict(step=step, event="tool_result", action=action, counts=dict(result["counts"])))
                except (ValueError, OSError, subprocess.SubprocessError):
                    result["events"].append(dict(step=step, event="tool_failed", action=action))
                    break
            else:
                target = "weak_literal" if action == "collect_weak" else "unresolved"
                collected, failed = 0, 0
                for row in result["candidates"]:
                    if row["status"] != target or not remaining:
                        continue
                    remaining -= 1
                    try:
                        citation = _cite(root, files, row)
                    except (ValueError, OSError):
                        row["evidence_status"] = "unavailable"
                        failed += 1
                        continue
                    row.update(evidence_status="source_bound", citation_id=citation["id"])
                    if not any(c["id"] == citation["id"] for c in result["citations"]):
                        result["citations"].append(citation)
                    collected += 1
                result["events"].append(dict(step=step, event="tool_result", action=action, collected=collected, failed=failed))
        result["evidence_counts"] = dict(Counter(r["evidence_status"] for r in result["candidates"]))
    return result
