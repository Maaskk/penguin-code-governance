# Private pull request integration

## What is new
The previous operational fixture passed 111 tests and 24 actual scanner invocations. This milestone reuses the scanner worker for a two-revision same-repository PR. It separates the GitHub REST base tip from the unique local merge base, compares the merge base to exact head, refuses fork/closed/ambiguous histories, and uses only exact Git blobs. The REST JSON is supplied by a trusted operator; its provenance and currentness are not cryptographically authenticated. No automatic network fetch, target checkout, target builds, hosted model requests, comment or remote publication.

Explicit secret scope is selected across both revisions. New/deleted files can be absent on one side. No fabricated scan is emitted if the selected scope is entirely absent on one side; missing artifact keeps coverage incomplete. Selected paths are excluded from ordinary scanning, even if no secret is reported. Scope remains selected only, not a DLP guarantee. Ordinary reports remain PRIVATE.

Four durable stages: scan merge base, scan head, A1–A4 review pair, seal. Both ordinary and restricted bundles are verified; private dossier records PR IDs, revision identities, scope counts, tool status and review receipt hashes. Replay verifies the same contract/artifacts, never automatically retries uncertain or failed execution. No automatic closure or merge.

## Local operator procedure
Obtain metadata with existing authenticated GitHub CLI, on a trusted engine checkout, for a PR you own/are authorized to audit. Review the metadata and explicitly select source paths for restricted scanning. Example (replace PR_NUMBER, exact SHA values are read from metadata; no branch names in worker):
    umask 077
    gh api "repos/OWNER/REPO/pulls/PR_NUMBER" > /private/path/pr.json

Ensure the local target checkout already contains base/head and their history. Fetching revisions is a separate operator action; do not run code from the PR. Run trusted engine module:
    python -m app.product_pr --local-scan --metadata /private/path/pr.json --repo OWNER/REPO --number PR_NUMBER --checkout /path/to/target --secret-path TRACKED_FILE --catalog /private/path/catalog.sqlite --trivy-cache /private/path/cache --bandit-image-id sha256:LOCAL_ID --job /private/path/new-pr-job

Repeat --secret-path as needed; paths must exist in at least one scanned revision. Job outside worktree, private 0700. Do not share ordinary raw artifacts externally. The worker deliberately does not check if the PR moved after metadata capture.

Local admission requires explicit private-data consent and expected repo, PR number and head:
    python deploy/pr_admission.py --admit-private --job /private/path/new-pr-job --database /private/path/workspace.sqlite --repo OWNER/REPO --number PR_NUMBER --head EXACT_HEAD

The importer reads completed durable stage records without executing or opening scanner/model/catalog connections, verifies bundle identities and report bindings, then inserts restricted and ordinary reports plus both product-review receipts and PR index inside one transaction. Duplicate exact import is idempotent. Local operator access to SQLite is trusted, not HTTP authorization; use a disposable private DB for initial tests. The existing service's named-account authorization scopes the read-only history API:
- GET /api/workspace/pr-reviews/list?repo=OWNER/REPO&number=7&limit=25&offset=0
- GET /api/workspace/pr-reviews/{dossier_digest}
Each entry has run_ids. Existing GET /api/workspace/{run}/product-reviews exposes receipt details. Both report scopes must be visible; viewer can read, unauthorized repo is absent/404. Historic admission, not live PR status. No frontend changes. Optional existing publish_receipt.py --product-review --expected-version 0 can publish only metadata receipt into an already admitted run; it does not admit raw reports.

## Proposed CI trust boundary (not deployed)
PR-triggered workflows are not inherently trusted; internal bundle consistency does not prove scanner execution. Existing workflow on integration now emits only status counts/identities by default using trusted BASE app/ci_status.py. Base branch must contain that module before enabling this workflow version; older base fails closed. Legacy raw upload requires explicit repository variable PENGUIN_ENABLE_LEGACY_RAW_ARTIFACTS=yes and same-repo PR. Automatic raw publication removed from proposed integration workflow: legacy manual dispatch requires default branch, explicit confirm_private, PENGUIN_ENABLE_LEGACY_RAW_PUBLICATION=yes, configured private publication environment, reviewed raw artifact. It rejects forks, stale base/head, non-first-attempt runs, wrong workflow ID and duplicate/oversized/expired artifacts, independently verifies bundle consistency. Configure environment reviewers before any use. This legacy path still permits sensitive ordinary raw data; not a secret-safe export or the new PR worker. No external publication is authorized by this change. Optional CI comments require PENGUIN_ENABLE_CI_COMMENTS=yes and never use artifact names as counts/verdicts. Existing main/VPS untouched. See https://docs.github.com/en/actions/reference/security/secure-use and https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-variables.

## Acceptance
bash scripts/product_pr.sh --live-pr uses 25 regression suites and a fresh local divergent synthetic PR with selected secret path added on head, previously accepted pinned images and cached intelligence. It checks source observations, retained dependencies, limited secret scope, four-stage replay, atomic two-receipt admission, scoped API. No downloads, hosted calls, real GitHub writes or deployment. Without flag only regression suites. Fresh test is same-repo-shaped fixture, not actual remote CI; live GitHub PR execution/merge/release remains pending.

### Cross-stage evidence binding

Before sealing or loading a completed job, verify the exact evidence member set and streaming SHA-256 of every SARIF, exit-code and dependency artifact in each review ZIP against both immutable scan-stage manifests. A separately valid bundle with different evidence is not sufficient. This is local consistency, not remote attestation.

### Optional live GitHub currentness guard

Local admission now accepts `--require-current-github`. After independently verifying the sealed job and before opening the destination database, it performs a single read-only TLS GET to api.github.com for the exact PR, compares repository ID/name, PR ID/number, open state, draft, base tip and head SHA. Rejects redirects, network errors, changed identity, malformed or oversized responses; no retries or remote writes. For public repositories use anonymous access; for private repositories provide an existing authorized read-only credential via APPSEC_GITHUB_TOKEN in the trusted process environment (never paste it into a chat, command argument or logs). See https://docs.github.com/en/rest/pulls/pulls . No raw PR metadata persisted. The printed check receipt is point-in-time and separate from the unchanged stored historical dossier and its identity. This is not remote attestation or a transaction spanning GitHub and SQLite; GitHub can change after the check. Historical offline admission remains available without the flag. New mock transport tests are in the consolidated PR gate; real GitHub acceptance pending.

### Selected secret execution receipt

New execution contracts opt into `selected_scope_receipt: 1`. After verifying scan artifact digests, the worker validates selected-path exclusion, present count, absent-side lack of scanner artifacts, successful restricted SARIF receipt, result count and all observation paths. The dossier contains `selected_secret_execution` with only per-side counts and execution status, added/deleted/common path counts and explicit limitations. It does not compare secret identities or infer closure. Historical contracts without the marker retain the prior dossier representation. Generic Gitleaks comparison remains incomplete by design; an absent file is not a successful clean scan. The Python-only synthetic fixture option binds the synthetic rule into policy identity and is not enabled by the production CLI. Live PR acceptance now requires actual marker detection and absence from durable JSON and bundle members. No general secret-detection recall claim.

### Standalone currentness transport acceptance

`python -m app.pr_remote --repo OWNER/REPO --number NUMBER --pr-id ID --repository-id ID --base-tip SHA --head SHA [--draft]` performs one real GET and checks exact independently supplied identity, then checks stale-head rejection against those same response bytes. This does not prove a second live read or admission, and does not scan or execute PR code. For private repos set APPSEC_GITHUB_TOKEN from an existing authorized credential in the local environment. For example, if GitHub CLI is already authenticated, use `APPSEC_GITHUB_TOKEN="$(gh auth token)" python -m app.pr_remote ...` without printing the token or using shell tracing. No new credentials or repository modifications are needed. Moved/closed PR, mismatched IDs, missing auth or network failure gives incomplete; obtain a fresh expected identity before retrying rather than overriding stale metadata.

### Durable currentness receipts

Successful currentness checks can now be stored in pr_currentness within the same transaction as local admission. Exact schema, fixed semantics, expected identity and UTC check timestamp (120-second freshness at admission, 5-second clock tolerance) are validated; unknown fields are rejected. Exact receipt replay is idempotent and the historical dossier ID/body is unchanged. A separate repository-scoped GET /api/workspace/pr-reviews/{ident}/currentness lists historical local-operator observations, not live PR status. No origin attestation, no signature, no raw GitHub body or token. Older admissions have empty history. trusted_pr records the second live identity check, and deploy/pr_admission records its optional check. This is still an operator trust boundary; remote PR can move after the read. Recovery includes the new table and checks its parent PR reference.

### Public repository guard

Legacy raw artifact upload and legacy manual VPS publication are now additionally gated on an explicitly private repository. A public or missing visibility flag cannot authorize either path, even if stale opt-in variables are set. This is defense in depth, not a guarantee against modified PR workflows. Keep raw audit data outside public Actions and prefer independently trusted local private admission. Previously retained artifacts and logs are not removed by these guards.
