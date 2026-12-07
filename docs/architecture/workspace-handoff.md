# Workspace handoff v1

Producer API: app.workspace_handoff.build_handoff(repository, execution_id, result), where result is a complete trusted local role_workflow.coordinate output, not a user/browser/model-supplied document. Consumer API: verify_handoff(envelope, repository, commit, execution_id), expected identity must come from an authorized persisted job, not from envelope alone. Envelope is {payload, sha256}; schema appsec.workflow.v1. Digest is canonical JSON SHA-256; no signature or authenticity claim. Reject unsupported schema, scope mismatch, extra payload authority, over-budget results. Pre-limit incoming body to 1 MiB before JSON parsing. Never expose arbitrary file paths to a worker. This schema is intentionally restricted to existing deterministic four-role control and archived configuration binding. It cannot represent hosted or autonomous runs yet.

A1 mode and coverage distinguish archive and validated live-receipt replay, not a fresh scan inside replay. A2 contains candidate groups and raw source references, not dedup truth or cross-run finding IDs. A3 preserves recorded decision/tool events, supported/contradicted/unknown claims and in-flight status; no fabricated timing, human-like thought trace or autonomous decision claim. A4 is always insufficient_evidence; no compliance/release authority. Citation IDs are references, not source proof by themselves; resolve through authorized repository/revision-specific evidence lookup and reverify before display. No source text or resource values included. No automatic attachment to a case by path alone, no overwriting human decisions. Unknown or failed admission must remain unavailable, not clean.

Hamza: implement an authenticated internal worker ingestion route (or local CLI initially), scoped append-only records keyed by repository, revision, execution ID and content hash. Retry same content idempotently; reject changed bytes for a finalized execution identity. Do not allow browser submission of machine records. Keep separate from manual cases, legacy advice and release gates. UI may display A1 coverage, A2 candidate groups, A3 event history/status, A4 unresolved review. No endpoint is implemented here. Six synthetic contract tests passed; actual archive replay export and consumer integration pending.

Example after archived replay with --output "$handoff/workflow.json":

```bash
python3 - "$handoff" <<'PY'
import json, sys
from pathlib import Path
from app.workspace_handoff import build_handoff, verify_handoff
folder = Path(sys.argv[1])
result = json.loads((folder / "workflow.json").read_text())
repo = "OWASP-Benchmark/BenchmarkJava"
execution = "public-control-01"
envelope = build_handoff(repo, execution, result)
verify_handoff(envelope, repo, "cf1a3e951c25e07dee587d5d6f5474f22f81928c", execution)
with (folder / "handoff.json").open("x") as out:
    json.dump(envelope, out, indent=2)
print(envelope["sha256"])
PY
```
