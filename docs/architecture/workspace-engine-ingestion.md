# Workspace engine receipt contract v1 — proposal for coordination

Application branch consumes the documented output of `app/role_workflow.py` at engine commit cad89a9. Engine code is unchanged. This API is implemented on the application branch; publisher integration still requires agreement with Ossama.

POST /api/workspace/{run}/executions accepts JSON with schema_version=1, execution_id, expected_version and result. Result is the complete deterministic_four_role_control output. Admission currently requires exact report commit, review_required=true, integer model_attempts=0 and object A1–A4 sections. Maximum serialized result is 256 KiB. Nested engine payloads are retained verbatim, not independently revalidated by this admission layer. They are publisher claims, never human adjudications.

Named reviewer accounts require an additional operator allowlist in REVIEW_ENGINE_PUBLISHERS (comma-separated usernames, empty by default). Existing repository scopes apply on writes and reads. Ingestion does not run scanners, models or claim verification. Trusted publishers must supply already validated engine results and redact provider secrets before publication.

The first publication expects version 0. An immediate SQLite transaction appends version N+1 only when expected_version=N. An identical retry of the immediately preceding publication returns the existing version and digest. Other stale writes return 409. SHA-256 records the admitted JSON identity, not attestation or semantic correctness. GET at the same path returns latest receipts with publisher and timestamp. Older versions remain in SQLite. No receipt changes the human case version, severity or release decision.

Agent Studio shows the true result mode and expandable A1–A4 payloads for the selected report revision. A missing receipt is unavailable, never a simulated execution. Proposal remains limited to the deterministic coordinator. Hosted-agent execution, streamed events, evidence attachment to case IDs, independent application-side claim validation, pipeline attempt receipts and cancellation need coordinated DTOs before support.

Cross-repository inbox GET /api/workspace/inbox/all supports q, owner=me (or username), status, offset and limit (1–100). Scope filtering precedes case projection. Results carry run/case identity, repository, revision, owner, lifecycle and suggestion. Offset pages use a deterministic report order but are not a snapshot across HTTP requests. Current implementation scans authorized report projections before pagination; benchmark and materialized indexing are required for large installations.

Pipeline receipts continue through the validated scan publication path documented in HAMZA_PROGRESS.md. The new engine receipt is not a pipeline completion receipt.

