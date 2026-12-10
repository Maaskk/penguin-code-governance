# AppSec release scope v1 — frozen 2026-12-10

Subject 24: Agent de conformité et audit de code (SAST orchestré).
This is the finite release contract. Changes require explicit scope approval.
Use a single integration branch, shared evidence and application APIs, not
parallel products. Frontend design is last. Existing UI is for acceptance.

## Baseline accepted evidence (historical, not fresh attestations)

- 73d9f35 operator: 5 tests, 10 discovery batches, 236 public CWE-328 files.
  Archived union TP89 FP0 FN40 TN107; fresh local hybrid TP129 FP0 FN0 TN107.
  Public development population, not independent holdout. No new model or
  SAST scanner calls. Evidence full-hash-20261210-200257.json stays private.
- a925beb: 5 tests, original 24-case configuration recovery, 10 verified
  bindings, six additional candidates, no extra false positives.
- c982e55: 22 focused tests; 22 observations, 14 groups, all require review,
  8 severity disagreements; CodeQL incomplete, 12 diagnostics; database
  idempotence and scope isolation verified. No automatic decisions.
- a1bc5fd: independently reconciled course defense evidence; 2316c3a:
  five accepted hosted Groq/Gemini responses, native tools separately
  verified at 31b3605. OpenRouter 429 and Alibaba 403 not live acceptance.
- Historical DefectDojo synthetic lifecycle accepted at 8495b42; see
  dojo-receipt-audit.md. Existing integration must be reused.
- GitHub Actions scan and comment succeeded on Dec 10; legacy main
  publication run 48568247035 failed at Retrieve the scan data.
  Integration branch uses explicit opt-in legacy raw publication;
  do not re-enable raw export as a shortcut.
- Codex RC d79cdb7: 3 implementation commits; 4 additional source files
  recovered from local ZIP. Latest RC regression execution unverified.
- Hamza stacked drafts #7–10; MCP and Code as Action delivery unaccepted.

## Gate B — unified backend (before ecosystem and frontend)

| ID | Deliverable | Starting state | Acceptance / stop condition |
|---|---|---|---|
| B01 | Recover Codex changes | recovered | Preserve original dirty checkout, reviewed branch contains all four source changes, no dependencies/secrets committed |
| B02 | Enrolled Git base/head | partial | Private operator allowlist; immutable revisions, synthetic Python/Java scan, malformed registry and cross-repo rejection; bind enrollment to checkpoint |
| B03 | Existing scanner execution | partial | Semgrep, PMD, Bandit, Trivy SCA/IaC, restricted Gitleaks, licensed CodeQL public scope; each receipt tracks actual coverage and failures |
| B04 | Job lifecycle | partial | Durable queued/running/review-ready, cancel, timeout, recovery, integrity and bounded worker, no duplicate uncertain external action |
| B05 | Hosted tools | partial | Native structured tool calls and reflection in worker; offline default; Groq/Gemini verified paths, other providers visible if blocked; explicit budget and consent |
| B06 | Hamza delivery | pending | Real MCP protocol and bounded Code as Action acceptance; no unrestricted exec; review stacked PRs before merge |
| B07 | Evidence reporting | partial | Original scanner evidence, citations, proposals, independent verifier, ASVS, human decisions separated; export and audit trail |
| B08 | Unified backend gate | pending | Actual API + worker + authenticated review, isolation and recovery, regression suite; tested disposable VPS runtime |

## Gate I — frozen ecosystem scope

Adapters may be optional runtime profiles. No new service is required to
run the core. Every integration needs version/license review, immutable
input scope, bounded execution, real controlled-fixture receipt, normalized
evidence or explicit interoperability result, and failure/disabled behavior.
Do not use a mocked call to claim a live integration.

| ID | Integration | Starting state | Minimum accepted delivery |
|---|---|---|---|
| I01 | DefectDojo OSS | historical live pilot | Connect existing outbox to product; explicit disposable import/reimport, readback, no auto-close, no duplicate writes; no private data export |
| I02 | OSV-Scanner | pending CLI | Pinned offline database or authorized public synthetic dependency fixture; compare advisory identities, report unknown DB/coverage |
| I03 | Syft | pending | Generate CycloneDX from controlled tracked fixture; bind inventory bytes to revision; compare with existing Trivy SBOM, no double counting |
| I04 | Dependency-Track | pending | Optional isolated self-hosted profile; upload synthetic SBOM, verify project/version and read back component/risk metadata; resource preflight |
| I05 | SpotBugs + FindSecBugs | pending | Pinned trusted precompiled or locally authored Java fixture only; no build/execute untrusted repo; normalized findings and source mapping limitations |
| I06 | Checkov | pending | Pinned offline IaC fixture, expected check and normalized evidence; no external credentials or arbitrary downloads |
| I07 | Zizmor | pending | Pinned offline GitHub workflow fixture, normalized findings, no execution of workflow or untrusted actions |
| I08 | OPA / Conftest | pending | Versioned deterministic policy over verified evidence summary; allow/review/deny tests, unknown or incomplete is not approval |
| I09 | Cosign / in-toto | pending | Local disposable signing identity, sign/verify artifact digest and provenance statement, altered artifact fails; no private key persisted in repo |
| I10 | OWASP ZAP | pending | Passive baseline against explicitly authorized disposable loopback web fixture; scoped network and limits; no active external scan |
| I11 | OpenTelemetry | pending | Real bounded local job/agent/tool spans, safe attributes only, no secret or source text, local exporter; no external telemetry required |
| I12 | ScopeForge | pending specification | Confirm exact project and supported interface before implementation; bounded import of authorized assessment evidence; if unavailable record explicit blocker, not invented integration |

## Gate C — CI/CD and deployment

| ID | Deliverable | Starting state | Acceptance / stop condition |
|---|---|---|---|
| C01 | PR scan and comment | accepted historically | Re-run exact final trusted base policy on authorized test PR, metadata status and evidence consistency |
| C02 | VPS publication | failed legacy path | Diagnose failed run; prefer existing trusted private PR re-scan/admission; keep raw export disabled by default; one successful authorized end-to-end publication with identity and scope receipt |
| C03 | Release deployment | partial | Build one immutable release, separate database, loopback/SSH, worker health, restart and rollback; no unrelated service disruption |
| C04 | Final integration gate | pending | All B/I/C acceptance receipts accounted for; blocked optional capabilities explicitly disabled with user-approved exception, never marked accepted |

## Gate F — final frontend

F01: coherent responsive workspace, repository/scan history and jobs.
F02: findings, evidence, reviewer controls and ASVS report.
F03: real four-agent timeline, tools, reflection, provider and scanner health.
F04: integration status, SBOM, policies and external sync/provenance.
F05: browser acceptance, actual actions, loading/error/empty states, no fake metrics.
Exit: tested against final backend APIs; no cosmetic work before C04.

## Gate D — delivery

D01: final report (French if required), architecture, evaluation and limitations.
D02: group defense slides and reproducible live/demo fallback.
D03: tagged source release, setup, licenses, evidence manifest and final check.
Exit: all planned functionality either accepted or explicitly dispositioned
with reason. Stop the project expansion here.

## Status rules

Statuses: pending / implemented / tested / accepted / blocked / waived.
Only a receipt with commit, exact command, scope, environment, results and
limitations can advance a gate to accepted. Historical receipts can be reused
when inputs and relevant implementation bytes match; never silently convert
an old run to fresh evidence. Keep failures visible. No numeric completion
percentage without a defined denominator. Review task IDs and status after
each batch; no new task outside v1 without explicit approval.

Order: B01–B08; I01–I12 (independent adapters may be built in parallel);
C01–C04; F01–F05; D01–D03. Current focus B01/B02. Scientific benchmark
work is closed unless a concrete regression invalidates accepted evidence.
