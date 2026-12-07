# Workspace engine receipt contract v1 — proposal for coordination

Application branch consumes the documented output of `app/role_workflow.py` at engine commit cad89a9. Engine code is unchanged. This API is implemented on the application branch; publisher integration still requires agreement with Ossama.

POST /api/workspace/{run}/executions accepts JSON with schema_version=1, execution_id, expected_version and result. Result is the complete deterministic_four_role_control output. Admission currently requires exact report commit, review_required=true, integer model_attempts=0 and object A1–A4 sections. Maximum serialized result is 256 KiB. Nested engine payloads are retained verbatim, not independently revalidated by this admission layer. They are publisher claims, never human adjudications.

Named reviewer accounts require an additional operator allowlist in REVIEW_ENGINE_PUBLISHERS (comma-separated usernames, empty by default). Existing repository scopes apply on writes and reads. Ingestion does not run scanners, models or claim verification. Trusted publishers must supply already validated engine results and redact provider secrets before publication.

The first publication expects version 0. An immediate SQLite transaction appends version N+1 only when expected_version=N. An identical retry of the immediately preceding publication returns the existing version and digest. Other stale writes return 409. SHA-256 records the admitted JSON identity, not attestation or semantic correctness. GET at the same path returns latest receipts with publisher and timestamp. Older versions remain in SQLite. No receipt changes the human case version, severity or release decision.

Agent Studio shows the true result mode and expandable A1–A4 payloads for the selected report revision. A missing receipt is unavailable, never a simulated execution. GET accepts history=true to inspect earlier versions. Exact tool/source_ref/location_index associations link engine observations to cases. Source-line similarity alone cannot establish a link. A3 claims appear in the case only when its binding source and sink line match the linked observation. Original nested results remain available in Studio.

Cross-repository inbox GET /api/workspace/inbox/all supports q, owner=me (or username), status, offset and limit (1–100). Scope filtering precedes case projection. Results carry run/case identity, repository, revision, owner, lifecycle and suggestion. The response snapshot contains through_event and through_report watermarks. Supply both on subsequent pages for stable report membership and human event projections. Scope authorization is reevaluated on every request. Current implementation scans authorized report projections before pagination, with further indexing appropriate for large installations.

Pipeline receipts continue through the validated scan publication path documented in HAMZA_PROGRESS.md. The new engine receipt is not a pipeline completion receipt.

## Publisher adapter and attempt history

`python deploy/publish_receipt.py BASE_URL REPORT_RUN result.json --username USER --execution-id ID --expected-version N` publishes the untouched coordinator result to the service. Supply a password through the interactive prompt or REVIEW_PUBLISH_PASSWORD. HTTPS is required except for loopback HTTP. The transport refuses redirects.

For GitHub Actions API run JSON, use `--pipeline` instead of --execution-id. The adapter maps id, run_attempt, repository.full_name, head_sha, status and conclusion. This requires no change to the engine or automatic production publisher.

POST /api/workspace/{run}/pipelines accepts schema_version=1, id, attempt, repo, commit, status (queued/in_progress/completed), conclusion, expected_version. It shares the explicit publisher allowlist and repository authorization. Completed runs require a conclusion. Other statuses require null. Repo and commit must match the report. Each attempt has independent optimistic versions and exact retry semantics. GET returns all recorded versions. Pipeline success and scan completeness remain separate. The UI links to the authoritative GitHub run and never authorizes a release.

GET /api/workspace/activity/all supports limit and before event-sequence cursor. It joins only authorized reports. POST /api/workspace/{run}/{case}/evidence-response requires expected_version, request_version and text. Only a pending request in the same case can be answered. History is append-only and the case resumes investigating when all pending requests have responses.

The adapter and HTTP admission are implemented. Operator provisioning and coordinated rollout remain team actions. Hosted-agent streams and automatic remediation verification still depend on engine/provider contracts.

