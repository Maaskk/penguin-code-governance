# Implementation checkpoint

Branch ossama/r0-evidence-runtime starts at f751e8b (open PR #6). Main b672a4a includes the approved team merge. Live server and store match main; the UI matches f724985. Rechecked using git ls-remote, gh pr view 6 and in-container SHA-256. No merge or deployment performed.

The restored R0 audit, raw scanner and reference experiment results are in docs/audit and docs/research. Baseline on 24 selected hash cases is TP 6, TN 12, FP 0, FN 6. The new experimental A1 runner used both real scanner images with zero model requests; its saved deterministic checkpoint resumed without rerunning tools. Historical four-role local advice, software fixture tests, and hosted model execution are separate evidence classes.

At resume the inherited partial severity patch passed 17 Python tests before the latest ASVS test was added. Browser tested evidence lookup, incomplete coverage, review persistence and Markdown export. Still pending at this checkpoint: invocation overrides, separate raw and effective levels, full-tree configuration experiments, and hosted model evidence.

## SARIF severity slice · 7 December

Restored baseline commit 2404271. app/sarif_levels.py resolves explicit result levels, non-failure kinds, the selected invocation's overrides, rule defaults and the SARIF warning fallback. Extension descriptors and the implicit single-invocation index are supported. app/review.py stores the raw optional value, effective scanner level and its origin. Reviewer adjudication is separate from suggested priority in the API and UI. Legacy reports retain their prior interpretation and identity. Source: OASIS SARIF 2.1.0 §§3.27.10, 3.48.6 and 3.51.3. Reviewed the Trail of Bits sarif-parsing skill against the standard.

python3 -m unittest discover -s tests -v passed 21 cases. The 16 original digest alerts contain no explicit result levels; their eight pairs each resolve to Semgrep error and PMD warning. tests/browser_severity.cjs used actual FastAPI, SQLite and Chrome on a disposable local database. It saved a human note and verified both original effective levels and the suggested error priority survived reload. See docs/research/severity/browser.json. Main, the open PR and live container hashes still match the prior forensic inventory.

## Java resource evidence slice · 7 December

Severity/browser checkpoint b39e3b4. Reran the original 24-case benchmark (34.85s, identical evaluation). Repeated the two scanners against all tracked files and ran java -Xmx600m app/java/ConfigDigest.java SNAPSHOT src/main/resources on the same revision. Ran python3 benchmark/configuration_eval.py and python3 benchmark/configuration_pairs.py. All exited 0. Raw SARIF, metrics, per-site provenance, timing and limitations are in docs/research/config-snapshot. The union recovered the six development misses. Across the full repeated hash category it scored 129 TP, 107 TN, 0 FP, 0 FN. On eight authored cases, strict resolver recall was 75%, with a deliberate unsupported intervening-call case. These are deterministic results. No hosted calls, paid services, new packages or production writes.

## Source-grounded investigation runtime · 7 December

Shared checkpoint 1a70d93: Ossama reported all 25 tests passed on macOS. Added app/investigation.py and tests/test_investigation.py on ossama/r1-source-evidence. The new runtime bounds lookup targets and steps, revalidates citations from immutable Git objects, labels deterministic and scripted fixture modes separately and never confirms or dismisses vulnerabilities. Eight new tests plus four source-evidence tests passed in a temporary local fixture environment (12 tests, 0.384 s); complete repository integration suite not rerun after this slice. No hosted calls or VPS changes. See docs/architecture/investigation-contract.md. Hamza owns application APIs and UI on his separate branch.

## Scanner observation to source investigation · 7 December

Ossama's macOS execution confirmed 33/33 Python tests passed in 6.035s at c86282d. Added a local bridge that selects a raw SARIF observation by artifact hash and result/location reference, uses the trusted scan-to-commit/path mapping, and retrieves bounded immutable Git evidence. Six new tests and the 12 prior focused tests passed (18 tests, 0.522s) in the isolated Python/Git environment using the fetched read_scan parser portion and exact SARIF severity module. The three new code files were checked by Git blob identity; replay CLI syntax checked only. Independently inspected archived PMD result 0 and upstream pinned BenchmarkTest00046.java line 50: MD5 call matches location. Added benchmark/replay_investigations.py for full archived replay against pinned OWASP Git objects. Container cannot clone the public repository (DNS unavailable), so no complete archived replay or fresh scanner run is claimed. New full suite and replay pending on Mac. No hosted calls, production changes, confirmed vulnerability decisions or performance metric changes.

## Configuration evidence bridge · 7 December

Ossama's Mac output at a77a8aa: 39/39 tests passed in 8.991s, archived scanner replay 16/16 evidence-ready (8 distinct locations, 6 files), zero new scanner/model runs. Semgrep and PMD matched citation IDs pairwise and retained error/warning. Added app/config_investigation.py to bind archived configuration observations to source and resource citations from exact Git objects. Seven new tests plus 18 existing focused tests passed (25 tests, 0.653s) in isolated Python/Git fixtures. Independently executed the unchanged ConfigDigest.java (Git blob df79b91cf0af499e676c6ae5030da0a58307a434, Java 21) on three new authored Git-tracked files: two emitted observations, both evidence_ready (MD5 weak candidate and SHA-256 outside weak list), third intervening-call case emitted no observation. That case remains unresolved, not safe. Added replay_config_investigations.py; syntax checked, complete archived public replay pending on Mac. Code blobs match tested bytes. No hosted calls, no changes to detector or detection metrics, no production changes.

## Durable deterministic investigation checkpoints · 7 December

Ossama's Mac output at 23bc504: all 46 tests passed (14.808s); pinned archived configuration replay returned 73 evidence_ready, 40 weak_digest_candidate and 33 outside_weak_list, unavailable [], zero model requests and fresh analyzer runs. Added app/investigation_checkpoint.py and seven tests. Executed `python3 -m unittest discover -s tests -v` in the isolated focused module workspace: 32/32 passed in 0.987s. Two concurrent SQLite writers produced two distinct ordered steps; simulated exception rolled back the in-flight read, resume retained the prior citation; altered evidence and a valid citation belonging to the wrong target were rejected. New source/test blob hashes 97fc28a07ad27f929cc52f28762e6b9ab1dda700 and 8e9a27e335236059c0786dbef1692f4b6a60e737 match tested bytes. Full repository suite pending on Mac. Deterministic local collector only, separate trusted SQLite file; not yet connected to scanner/configuration bridges or hosted model loop, no real process-kill test, no detection score changes. No deployment or paid calls.

## Durable artifact-bound investigation · 7 December

Base d7652f7 confirmed on GitHub. Extracted shared scanner/configuration manifest builders and retained existing nondurable APIs. Added durable wrappers binding the exact raw observation metadata and bridge implementation hashes into the execution contract. Changed checkpoint policy invalidates earlier checkpoints; use a new database/run. Four new tests plus 32 prior focused tests passed in isolated Python/Git workspace (`python3 -m unittest discover -s tests -q`, 36 tests, 1.914s). Child process terminated by os._exit(73) during a lookup inside SQLite transaction; prior committed step survived and resume completed without duplicate records. Changed artifact and same-target/different-row checkpoint reuse rejected. Source hashes checked against uploaded Git blobs. Public replay CLI syntax checked only. Full suite (57 expected) and public replay pending on Mac. The focused workspace uses the read_scan parser portion, not the entire app. No model calls, fresh scans or production changes.

## Independent configuration policy claims

Mac at 15e517e: 57/57 tests in 16.303s; public process replay paused -> evidence_ready -> unchanged evidence_ready, same two citation IDs, two persisted steps. Four ResourceWarning messages for SQLite connections. Closed four connections in checkpoint tests (SQLite context manager alone does not close). Added independent full-resource policy check with supported/contradicted/insufficient_evidence outcomes, including both contradiction directions, partial resources, duplicate keys, escapes, bare CR and CRLF fixtures. First stricter parser run found a CRLF reconstruction bug; corrected it. Focused Python/Git suite `python -W error::ResourceWarning -m unittest discover -s tests -q` passed 42 tests in 2.850s on Python 3.13.5, six additional tests. Updated archived replay CLI flag --verify-claims syntax-checked, not executed against public checkout here. Git blob IDs match tested files. Full 63-test repository run, Python 3.14 resource-warning verification and public claim replay pending. This verifies classification of a full committed resource only, not Java dataflow, security purpose or exploitability; no model calls or new detection metrics.

## Independent local Java flow witness

Mac at 806073e: 63/63 tests in 32.777s, no SQLite ResourceWarning in supplied output; archived resource claims supported 73/73, no unsupported claims, zero fresh analyzer/model calls. Added independent parse-only Java local-flow checker with Python Git citation bridge. The unchanged detector is not the verifier: it shares the JDK AST frontend but uses separate witness checking, fresh Properties declaration, literal classpath lookup, exact resource and property key, local aliases and literal overwrite tracking. Eight new tests include supported, contradicted and insufficient-evidence cases, source tampering, unknown calls and obvious name shadowing. Focused suite on Python 3.13.5 and JDK 21.0.12.1: 50 tests, 9.250s, `python -W error::ResourceWarning -m unittest discover -s tests -q`. Replay CLI syntax checked only. Full 71-test repository suite and public flow replay pending on Mac. No changes to detector, baseline or benchmark labels, no fresh detection metrics or model calls. The witness is syntactic, not Java type attribution, runtime reachability or security verdict.

## Bounded A3 verification decision loop

Mac at 668601d: 71/71 tests (84.576s), archived replay 73 evidence-ready, 73 resource claims and 73 local-flow witnesses supported; zero fresh analyzer or model calls. Added durable A3 claim decision loop, fixed hosted adapter and public replay CLI. Eight new regression tests passed in 2.086s; focused local suite 58/58 in 13.036s with `python -W error::ResourceWarning -m unittest discover -s tests -q`. Tests exercised actual Git/Python/JDK verifier tools, scripted contradiction-driven stop, invalid actions, persisted interruption reservation, missing provider configuration and mocked HTTP transport. No live HTTP model calls. CLI syntax checked; full suite (79 expected) and public replay pending. The two-tool loop is narrow, not four coordinated agents, not proof of model intelligence. Provider receives only fixed status/action enums, and free-route restrictions are requested but unverified against a live service. No keys configured, paid calls or production changes.

## Four-role deterministic integration control

Ossama's Mac at fafd4b5: 79/79 tests passed in 57.693s. Public A3 replay paused -> claims_supported -> unchanged claims_supported; both verifiers supported, two durable steps, zero model attempts. Unconfigured hosted invocation returned provider_unavailable with zero attempts. Added role_workflow.py to coordinate archived scanner replay, candidate citation correlation, durable deterministic A3 configuration verification and explicitly unassessed ASVS. Executed seven isolated coordinator unit tests with fixture handoffs (all passed, 0.001s); Python syntax checked the replay CLI. Uploaded code blobs match locally tested bytes. Full suite (86 expected) and end-to-end public replay not yet run here. A1 is archive ingestion, not live scanning; A2 deterministic correlation preserves all raw observations; A3 verifies one configuration row; A4 is an applicability question, not a compliance decision. This is an integration control, not four autonomous agents. No live model requests, fresh detection results, deployment or paid calls.

## Live A1 receipt handoff

Mac at a68e526: 86/86 tests in 56.785s, both archived four-role replay outputs identical (16 observations, eight candidate groups, no related scanner refs for selected configuration row, two supported A3 claims, unassessed ASVS, zero fresh scans/model attempts). Added strict local deterministic planner receipt validator and live-receipt adapter to existing four-role control. Six new tests plus seven existing coordinator tests executed in isolated workspace, 13/13 in 0.009s, using fixture receipts with actual file hashes, not actual SARIF parser or live scanner execution. CLI syntax checked; full suite (92 expected) and fresh Docker planner + receipt replay pending on Mac/VPS. Require exact planner contract, completed attempts, recorded artifact bytes, explicit exit sidecars and successful invocation metadata; fail closed for missing/incomplete receipts. Private trusted storage assumed, no attestation. Configuration input remains archived. Scanner rules, dataset and detector unchanged. No Docker executable in assistant environment, no fresh scan or new model request made. No new detection accuracy claim.

## Fresh scanner run and independent cohort setup

Mac at 784f19d: 92/92 tests (102.715s). Initial launches failed with Docker exit 125 and missing images; strict handoff refused. User pulled exact image digests and used a new directory. Both scanners parsed on first attempt, 16/16 observations evidence-ready, eight candidate shared locations, A3 claims supported on archived row, A4 insufficient_evidence. Zero model requests. Added read-only image preflight and frozen Juliet extraction for the new probe; original planner unchanged. Five focused tests passed (0.006s, Python 3.13.5) with mock Docker and ZIP fixtures. Real archive unavailable here. New probe CLI not executed or end-to-end tested. Full 97-test suite pending. No new accuracy claim or deployment.

## Independent Juliet probe and location scoring foundation

Mac at 7efccda: 97/97 tests in 60.372s. Official archive downloaded; extractor accepted checksum and 51 Java source files. Fresh scanner probe completed two attempts with 34 Semgrep weak-java-digest observations and 34 PMD WeakDigestLiteral observations, zero model requests, accuracy_scored=false. Equal counts do not establish shared locations or recall. Added pure location scorer and six focused unit tests; all six passed on Python 3.13.5 with resource warnings enabled. Tests use synthetic annotations and predictions only, not Juliet truth. Full suite 103 expected. No oracle yet, no score computed. Source-only archive needed for independent annotations before inspecting raw SARIF locations. Aggregate alert counts already known, so not fully blinded. Scorer trusts manifest and annotation authenticity; future CLI must verify actual source bytes, line bounds, frozen oracle digest and scanner receipts before scoring. No additional model or scanner execution here.

## Juliet source-only AST development follow-up

Executed the new parse-only DiscoverDigest tool against the supplied 51 public Juliet source files, with actual SHA-256 checks and Java 21.0.12.1. Replayed the user-provided real Semgrep/PMD SARIF under the recorded policy/image contract and exact artifact hashes, exit codes and invocation metadata. Frozen oracle SHA-256 a859baf666417711d9b6302d22cf03a177374262467d995782031e0868f2f759. Baseline each scanner and union: TP34 FP0 FN17 TN96 on 147 annotated sites, recall 66.67%, precision 100%, F1 80%. AST direct-literal tool and hybrid: TP51 FP0 FN0 TN96, zero unmatched, 51 weak_literal and 96 outside_weak_list. All 17 MD2 misses recovered. Actual AST execution, no fresh SAST execution or model requests here. Eight focused tests (six scoring, two new JDK tests) passed in 1.949s; full suite 105 expected. The change follows inspection of baseline results, hence development follow-up on the same corpus, not a new holdout. Intended weak digest selection labels, not runtime exploitability; shared IO helper not supplied. No scanner policy changes or production integration.

## Workspace handoff v1

Mac at cad89a9: 105/105 tests twice (71.199s and 85.152s). Initial evaluation failed because oracle was missing locally, then succeeded with original frozen oracle. Exact baseline/hybrid location scores reproduced, zero model requests and zero fresh scanner runs in evaluation. Added review-only workspace projection with versioned schema, repository/commit/execution ID, bounded scanner observation metadata, citation references, deterministic claim event records and unassessed ASVS. Six focused fixture tests passed (0.002s), exact code blobs verified. No source text exported. Not a signature, authenticity check, or permission gate; trusted worker admission and tenant authorization remain consumer responsibilities. No database integration or live hosted agent validation. Full suite 111 expected; actual archived workflow export pending. Hamza branch not changed.

## Bounded public-corpus discovery controller

Mac at c9c5be3: six focused handoff tests passed (0.004s), actual archived OWASP four-role workflow exported and handoff validated (SHA-256 3bd842d951abae0d035a1da4fd086bb40435beb674c39de04b1d3a0267567ebf). Prior 105-test suite plus six focused tests verified separately, not one full 111-test run. New discovery controller snapshots authorized manifest-bound public sources and selects discover, collect_weak, collect_unresolved, or stop from tool-result status/counts with at most four decisions and 64 citation attempts. Five real JDK tests passed locally (3.884s), including adaptive scripted selection, parse failure, invalid capability, source tamper and exhausted budget. Actual Juliet replay: 51 weak_literal, 96 outside_weak_list, 51 source_bound, zero failures and no model requests. This is not a new independent accuracy measurement. Source-bound excerpt IDs are not commit citations or semantic proof. No persistence of discovery decisions, hosted transport, or A3/workspace integration yet. No claims of live autonomy or production readiness.

## Immutable Git discovery adapter

Mac at 4c1e40e: five focused discovery tests passed in 17.375s; actual Juliet replay produced 51 weak literals, 96 outside weak list and 51 source-bound candidates, zero failures/model requests. New Git adapter stages explicitly authorized regular Java blobs at a full commit, preserves distinct repository paths across duplicate basenames, and rechecks collected excerpts with GitEvidence. Three integration tests passed locally (2.932s) with real Git/JDK, including scope rejection, working tree mutation, separate revision and evidence budget. Real public Juliet sources committed to a temporary local fixture repository (363b1a67c268050b27347ec09fddd0c1155aa1e6): 51/51 candidates git_bound, 51 unique citations, 96 outside weak list, zero model calls. Not upstream Juliet Git provenance or new accuracy evaluation. Full suite 119 expected; not run together. Existing controller decisions still local, no durable resume or hosted model. No workspace admission or cross-role integration yet.

## Fresh configuration follow-up

Mac at d20a80d: three Git discovery tests passed in 10.591s. Two identical OWASP development-scope replays reported 29 digest selections (8 weak_literal, 10 unresolved, 11 outside_weak_list), 18 git_bound candidates, no model requests. Added a local deterministic bridge to rerun ConfigDigest on authorized unresolved-source blobs plus explicitly authorized resource blobs at the exact revision, match only unique candidate path/line and unique binding row, and invoke existing resource and local-flow verifiers. Three focused tests passed locally in 2.065s (including real Java analyzer MD5/SHA-256 configuration changes and parse failure); helper blob verified. Full bridge and CLI not executed locally, OWASP follow-up results unknown pending Mac execution. No claim of resolved count, new accuracy, hosted autonomy, durable runtime or production readiness. Full suite 122 expected, previous checkpoints tested separately.

## Scanner/discovery/configuration association

Mac at 5b1d30a: three focused tests passed (4.419s). Actual fresh configuration follow-up generated ten bindings on the pinned 24-file OWASP development scope; all ten independently supported (six weak_digest_candidate, four outside_weak_list), artifact SHA-256 9977c210abe728bc148ff2066caae24992c0b668d6efc9bc90ba129008cad07c. These are local witnesses, not exploitability or new independent accuracy. Added A2 review-only location associations over trusted scanner and fresh discovery/configuration outputs, retaining raw records and flagging ambiguity. Six synthetic focused tests passed locally (0.001s), CLI syntax checked. Actual integrated replay pending Mac. Full suite expected 128, not run together. No hosted calls, autonomous execution, persistence, workspace admission, or deployment in this slice.

## Persistent four-stage review control

Mac at 0128ed0: six focused association tests passed (0.002s). Actual integrated replay on pinned OWASP development scope: 16 archived scanner observations, 18 discovery candidates, 10 supported configuration investigations; eight candidate shared locations and ten locations with no recorded scanner observation. One fresh configuration analyzer run; zero fresh SAST runs or model attempts. Prior follow-up classified six of the ten config candidates weak, four outside weak list. Added durable scan/investigate/associate/review stage checkpoints with SQLite reservation before work, digest validation, contract binding, and conservative review questions. Six local fixture tests passed with ResourceWarning as error (0.034s); CLI syntax checked. New integrated durable replay pending Mac. Full suite expected 134, not executed together. No live model, autonomous four-agent claim, release approval, production merge or deployment.

## Non-digest SQL injection baseline

Mac at 20e4484: all six durable workflow tests passed (0.060s). Actual initial scan ingestion, resume with investigate/associate/review, and terminal zero-stage reuse succeeded. 18 review questions, eight shared and ten unobserved locations, one recorded fresh configuration analyzer run, zero hosted calls/fresh SAST in replay. Pinned upstream labels reviewed: 504 sqli files (272 true, 232 false). Predeclared selection of 50 per class by SHA-256 rank, seed appsec-sqli-baseline-v1, same pinned Git revision and label blob. New limited JDBC sink and request-to-SQL taint Semgrep rules, unchanged digest rules. Five local selection/scoring fixture tests passed (0.001s), CLI syntax checked. No Docker available locally; rule validation and actual scores pending Mac. Full suite expected 139, not executed together. File-level labels, not location-level oracle; public source comments may expose intended labels, no full blinding claim. This is a separate new development baseline, not AI performance or full Semgrep product coverage.

## Recorded SQL injection baseline and paired audit

Mac at 8103509: all five focused tests passed (0.001s). Actual pinned Semgrep scan completed with exit 0, 100 targets, 50 positive and 50 negative. Sink control: TP37 FP38 FN13 TN12, precision49.333%, recall74%, F1 59.2%, accuracy49%. Request taint: TP31 FP24 FN19 TN26, precision56.364%, recall62%, F1 59.048%, accuracy57%. Policy SHA-256 80298f06e10d7e34c1c7a98f126059f5ccbd27096c8b63342c9a31f39601a129; scanner artifact SHA-256 664616cadb7ab9d4ce6248389e7b90d21686afa97e8630df27e10fa4f8c5fe7d. Zero model requests. Aggregate results alone do not establish overlap or error causes. Added paired audit preserving per-file outcomes and alert ranges, union/intersection, exact recorded hashes, manifest checks against pinned Git sources/labels, and a public evidence ZIP export. Four focused synthetic tests passed locally with ResourceWarning as error (0.003s), CLI syntax checked, exact tested blobs verified. Full actual audit awaits saved artifacts on Mac. Full suite expected 143, not yet run together. No policy changes or new scanner calls.

## SQL injection paired audit verified on Mac

At 26c5e56, four focused tests passed (0.004s); actual audit reproduced scores and recorded hashes with zero new scanner runs. Positive agreement: both31/sink-only6/taint-only0/neither13; negative agreement: both24/sink-only14/taint-only0/neither12. Union and intersection equal sink and taint respectively. Public evidence ZIP generated in Downloads on Mac; not yet available here for source-level analysis. No rule changes or new tests. 143 tests implemented, prior full suite and focused checks run separately. No hosted requests or production changes.

## SQL source forensic review and AST evidence inventory

Uploaded ZIP SHA-256 5ecb53fa35927e315bda532fe83e51eb31286de1a32be55c3618c5745763ee70; verified 100 source hashes against manifest, exact frozen scanner and policy hashes, exit zero, 100 scanned targets, no JSON errors. Independently recomputed TP/FP per rule from raw scanner alerts and manifest labels. All 13 shared positive misses use Spring JDBC APIs excluded from original policy, as do 12 shared negative misses. Source review of 24 shared FPs: 13 constant arithmetic conditions, four constant switch selections, six list-index/removal patterns, one map overwrite. Six additional taint misses: four collection-based cases, two request-wrapper cases. These are observed patterns, not a proof of internal Semgrep reasoning. Implemented parse-only SqlEvidence.java with bounded hash-verified input, syntactic call inventory, narrow local integer/char constant evaluation. Four actual JDK fixture tests passed in 2.807s. Executed on all 100 uploaded sources without passing labels as features: 75 jdbc_call, 25 framework_call, 31 constant_condition, 17 constant_char_selector. All files contain at least one syntactic candidate. No revised vulnerability metrics, no model calls, no new SAST scans. Code hashes verified. Full suite expected 147, not executed together. This is development-set analysis, not a blind holdout. No deploy/main merge.

## Bounded collection origin inventory

Mac at 71e0df9: four focused SQL inventory tests passed (5.652s); actual inventory reproduced all four feature counts (75 JDBC, 25 framework, 31 constant conditions, 17 constant selectors). Added parse-only collection origin tool tracking a fresh explicitly qualified ArrayList/HashMap within one straight-line block, literal indices/keys, insertion/removal/overwrite, with conservative invalidation for unknown operations. Five actual JDK tests passed locally in 7.607s with ResourceWarning as error. Executed exact tool on all 100 uploaded hash-verified public sources, file/hash-only manifest: 40 read observations in 37 files, 15 literal origins, 19 identifier origins, six unresolved. Identifier origins occurred in both positive and negative files; no vulnerability prediction or dismissal follows from these features. No new SAST/model requests. Code blob hashes verified before commit. Full suite expected 152, not run together. Source-to-SQL propagation still pending. No main merge/deploy.

## Local collection-to-SQL dependency witnesses

Mac at 2bdf729: five focused collection tests passed (15.615s), 40 read observations across 37 files, 19 identifier_origin/15 literal_origin/6 unresolved. New SqlReadFlow parse-only pass reruns both inventories with hash-bound file scope, links unique collection-read locations through local assignments, concatenation, conditional branch union and simple try body to first arguments of candidate SQL calls. Five real JDK focused tests passed locally (15.641s) with ResourceWarning as error. Actual 100-file development run: ten links across ten files, six identifier_origin and four literal_origin. Post-hoc comparison to uploaded labels and audited baseline: all six identifier-origin links in positive files missed by taint; four of these detected by sink control and two missed by both. All four literal-origin links in negative files unflagged by taint; two flagged by sink control. This is a narrow syntactic may-dependency, not source taint or exploitability proof, and is not exhaustive. Missing link does not imply safety. No classifier or revised detection metrics, new SAST or model calls. Full suite expected 157, not run together. Exact tested blobs verified. No merge/deploy.

## Hosted integration budget checkpoint

Mac at 8031c30: five SQL read-flow tests passed (36.030s), ten links in ten files reproduced (six identifier, four literal). User reports Alibaba Qwen, Gemini, OpenRouter and Groq environment variables loaded locally; authentication not tested. User explicitly requires conserving limited free API quotas. Recorded zero-spend and offline-first requirements in docs/architecture/hosted-budget.md. Alibaba visible free allocations did not establish a text-generation entitlement. No provider requests, code changes, paid inference, deployment or merge. Next implement shared budget enforcement and provider adapters with mocked tests before a bounded live trial.

## First shared hosted budget guard

Added a private SQLite per-experiment request ledger, explicit live opt-in, 1–4 request contract, fixed model, small payload/output bounds, durable reservations, sanitized token usage, block on failed/uncertain/unreported usage. Five local ledger tests passed (0.044s), tested blobs verified. Wired both OpenRouter adapters to the same ledger and updated existing mocked transport tests and execution contracts. Integration tests and full suite pending Mac; no live requests. 162 tests expected. This is a trusted local experiment guard, not a global account quota, certified tokenizer, or provider-wide spending guarantee; token reservation is a conservative accounting allowance, actual usage checked after response. Other provider adapters still pending. Hamza branch 4d1cb5d checked; deterministic ingestion v1 only, no branch merge or deployment.

## Hosted budget integration verified on Mac

At b879ac7, all 18 focused offline tests passed: budget 5/5 (0.026s), claim agent 8/8 (11.699s), planner 5/5 (0.036s). Mock transport and durable reservation behavior verified. No live inference consumed by these tests. 162 implemented tests; complete combined suite not yet run. Next execute exactly one explicitly opted-in OpenRouter decision on archived public benchmark metadata, using the listed free model nvidia/nemotron-3.5-lightning:free and a private one-request ledger. No other provider activation, fallback or repeat after failure. Actual model response, usage and account routing eligibility not yet verified. No code changes, merge or deployment in this checkpoint.

## First live attempt and safe diagnostics

Mac at f46c5ec: one hosted decision reservation, zero accepted model responses, no verifier call, ledger failed with unknown token counts. No retry. Original error not recoverable from saved state. OpenRouter's public Nemotron 3.5 Lightning free model page discloses NVIDIA data collection, potentially incompatible with deny routing. Not a confirmed cause. Added allowlisted A3 HTTP/transport/budget reason codes and read-only GET /api/v1/key metadata inspection, no raw response/credentials printed. New tests authored, not yet executed. Existing privacy and zero-price restrictions unchanged. Next run offline tests and metadata only. No new inference, main merge or deploy.

## Multi-provider read-only preflight

Mac at 9dccea6: provider diagnostics 3/3 (0.004s), claim agent 8/8 (11.844s) passed. GET key metadata returned metadata_unavailable without HTTP status. Authentication and original failure cause not established. New preflight checks official read-only OpenRouter key and Gemini/Groq model list endpoints, distinguishes TLS/DNS/timeout/connection/HTTP/response errors, uses curl status-only comparison after transport failure with verified TLS and credentials over stdin. No inference, no raw response or keys printed. Six mocked tests passed locally (0.008s); exact tested blobs verified. Actual metadata checks pending Mac. Alibaba stays disabled; listed models do not prove free eligibility. 171 tests implemented, combined suite not run. No production changes.

## Provider preflight results from Mac

At 6ed20c9, all six preflight tests passed (0.015s). All three Python HTTPS connections failed TLS certificate verification. With certificate verification still enabled, curl returned HTTP 200 for Gemini and Groq model metadata, HTTP 401 for OpenRouter key metadata. This establishes Gemini/Groq metadata access, not free inference eligibility. OpenRouter credential requires correction. Original failed inference cause remains unconfirmed. Repair the active Python trust store, replace or reload the OpenRouter key securely, and repeat read-only preflight before any live requests. No further inference requests made. Alibaba generation remains disabled. No runtime changes, main merge, or deployment in this checkpoint.

## TLS resolved; Groq A3 adapter

Operator reports Python 3.14.5 Homebrew CA bundle restored with SSL_CERT_FILE and 195 trusted certificates. All three read-only preflights HTTP 200 via Python; OpenRouter free tier true, usage and limit zero, Gemini/Groq models listed. Groq includes qwen/qwen3.8-27b. No further inference requests. Added fixed native Groq Qwen A3 transport using exact model/endpoint, explicit operator confirmation of Free tier, existing public status-only payload, one experiment ledger and 50 max completion tokens, no reasoning tokens requested. No retry or provider fallback. Operator Free-tier confirmation is not machine verification of billing. Added four mocked tests; unexecuted at commit. Existing tests require rerun. OpenRouter constraints unchanged, planner remains OpenRouter-only, Gemini adapter and Alibaba generation pending. No production merge or deployment.

## First valid live decision and fourth-provider metadata

Mac at 5f13862: Groq transport 4/4, budget 5/5, claims 8/8, planner 5/5 offline tests passed. Actual native Groq qwen/qwen3.8-27b public benchmark decision returned stop (review_requested), one model attempt and one accepted response, no verifier executed; budget completed with 95 prompt and 12 completion tokens, total 107. This demonstrates live bounded decision and abstention, not useful tool execution or multi-agent completion. Earlier OpenRouter metadata reported zero usage and limit. User requests native Alibaba key not be forgotten. Added read-only Singapore workspace model metadata using documented GET /api/v1/models and validated single-label workspace ID; no generation, no claim of free inference entitlement. Two added fixture tests not yet run. Alibaba generation remains blocked until actual model quota and stop-on-exhaust verified. No additional live inference, main merge or deployment.

## Alibaba billing-risk checkpoint

Mac at 9abc385: all eight provider preflight tests passed (0.017s). Native Alibaba read-only metadata returned HTTP 400; authentication not established. No Alibaba inference performed. Operator wishes to remove Alibaba payment card; advise revoking unused key, checking resources and bills, and using official unbind/support procedure. Native Alibaba remains excluded from hosted generation; Groq Qwen is the validated alternative. Card removal and account state not verified. No additional inference, runtime changes, merge or deployment.

## Four-provider plan retained

Operator explicitly clarified that native Alibaba Cloud must remain in the architecture with the same zero-spend constraint. Supersedes the previous recommendation to remove the card/revoke the key; no account changes were performed by assistant. Retain DashScope credentials locally and native Alibaba as a planned provider, generation disabled until exact model free quota, expiration, region and Stop-on-Exhaust verified. Read-only metadata HTTP 400 remains unresolved; no assumption about credential validity. Continue useful engine and workspace integration work in parallel with metadata-only configuration diagnosis. Groq Qwen is a separate provider with one accepted live decision (107 tokens); Gemini and OpenRouter authenticated, live generation not yet established. No additional inference or deployment.

## Hosted Studio receipt export

Implemented a separate narrow hosted A3 export for a dedicated successful one-request ledger. Reads saved SQLite records only, rebinds input evidence, verifies scope and trace shape, redacts local paths and source excerpts, retains exact action and usage. Five offline fixture tests authored, not yet executed. No change to Hamza's branch or existing deterministic ingestion; contract proposal and original frontend requirements recorded in docs/architecture/hosted-studio-receipt.md. No new model calls. Export existing Groq stop decision rather than rerun it. Next validate on Mac and integrate authenticated hosted receipt admission; subsequent agent policy work must improve evidence collection without forcing a model to hide uncertainty. All four providers retained; no main merge or deployment.

## First integrated platform branch

Mac at a51730b: hosted receipt tests 5/5 in 0.114s; test fixture ResourceWarning for unclosed connection. Actual saved Groq receipt exported, sha256 e48f025ea6131eb5674022ae5de45f1df2a4f350652c0bb1d4d6d53be5fa07c0, stop, 107 tokens, no tool execution. Two-parent integration commit 06ea2825 combines exact engine a51730b and workspace 4d1cb5d trees from base 1a70d93; 115 engine paths, 23 workspace paths, no overlap or tree mismatches. Added independent strict hosted receipt schema, immutable authenticated scoped API, publisher mode, Studio display and Dockerfile inclusion. Fixed fixture connections. Four API/validator tests authored, not run. No provider requests. All four providers retained. Combined regression, real publisher/browser verification, useful hosted tool execution and autonomous multi-agent intelligence still pending. Main and original branches untouched.

## Integrated HTTP tests verified; local preview

Mac at f0920e7: hosted receipt 5/5 (0.064s), hosted ingestion 4/4 (2.190s), workspace API 7/7 (5.302s), integration API 5/5 (6.674s), total 21/21 passed. Prior SQLite fixture warning absent. Added disposable loopback-only preview script using archived public scanner comparison and the existing actual hosted receipt; named repo-scoped preview login, actual HTTP publisher, duplicate replay/readback checks, no model calls, legacy assist blocked in preview. Opens Studio from fragment. Script not yet executed; browser rendering pending. No production state or API quota consumed by this checkpoint. Original branches and main unchanged. All four providers retained.

## Evidence-first policy and open-source roadmap

Operator screenshot confirms real hosted receipt in Studio; current frontend is functional prototype and premium redesign remains pending. Added opt-in evidence-first-v2 A3 policy: improved prompt, one hosted decision, remaining verifier local, contradiction early stop, abstention preserved. Three offline tests authored but not executed. Completed mixed trace receipt extension pending. User requested DefectDojo and other open-source integrations; recorded optional DefectDojo API, Dependency-Track, complementary scanners, policy/attestation and scoped DAST roadmap in docs/architecture/open-source-integrations.md. No external software installed, no live inference, all four providers retained, no deployment/main merge.

## Paired A3 development experiment

Operator at c28ac7c: 29/29 focused tests passed. New Groq evidence-first-v2 request accepted, stop, 158 tokens, no verification tools. Exported receipt SHA-256 897dab74e6c6caf205445c1d238b4eb0c43ee953b56e2a0bbb2d04718b697145. Local deterministic control on the same public row completed resource and flow with supported statuses, zero model attempts. Added read-only paired comparison, six authored regression tests and a baseline-first A3/A4 design note. Tests not executed in assistant environment; actual comparison CLI pending Mac. No further inference, deployment or main merge. No accuracy, exploitability or compliance claim.

## Baseline-first digest use context

Mac at 40bc359: six comparison tests passed in 0.073s, actual paired export validated equal input and runtime hashes. Added parse-only Java digest-use observer, immutable citation bridge, mandatory local baseline and public replay CLI. Seven real Git/JDK test methods authored, not executed here. Public row inspected directly at pinned commit but new parser not executed. A write-named call is not proof of storage or cryptographic purpose; no model inference, new scanner accuracy, deployment, main merge or frontend changes.

## Digest destination evidence

Mac at bbeaede: 27/27 targeted tests passed in 58.860s; pinned row 0 actual digest-use result write_named_call_argument, zero model attempts. Added bounded receiver-constructor syntax probe, citation join and deterministic destination control. Six tests authored, not executed here. No actual destination or security-purpose verdict, hosted call, frontend modification or deployment.

## Frozen digest cohort and offline policy evaluation

Mac at eabbcd5: receiver tests 6/6 in 16.994s, real public row 0 file_writer_constructor, zero model attempts. Frozen 12-case stratified development pilot from 73 archived rows; row 0 excluded. Added exhaustive reference runner and fixed budget-two offline selection projections, seven authored tests pending execution. No held-out labels, model inference, actual runtime I/O proof, frontend changes, main merge or deployment.

## Durable multi-role pilot control

Mac at 7dd3a5e: seven cohort tests passed, actual 12-case report showed six supported weak candidates and six outside scope; all six receiver probes FileWriter. No ranking signal. Added durable A1 archive/A2 correlation/A3 evidence/A4 review orchestration with stage-order binding, no new inference or scanner run. Seven tests authored, pending execution. No autonomous-agent claim, main merge or deployment.

## SQL multi-role evidence control

Mac e36a6ef: 13/13 focused tests passed. Real hash control A1-A4 review_ready, 16 archive observations, 12 no-match cases, 6 supported weak candidates and 6 outside scope; replay no tool execution. Added separate SQL control reusing exact saved scanner artifact, real AST inventory and collection dependencies with Git citations and all-file review. Seven tests authored pending Mac. No new inference, scan, deployment or frontend changes.

## SQL bounded selection

Mac 05bf9e9: 7/7 tests, actual SQL A1-A4 completed with 130 alerts, 75 overlapping calls, 25 nonoverlapping calls, 10 unmatched alerts, ten local dependency links and 100 review questions. Final replay not reported. Added bounded one-case selection with offline policy and opt-in Groq adapter, durable decision/tool/review stages; seven fixtures authored, unexecuted. No model inference, deployment or frontend modifications.

## Successful hosted SQL selection and mixed receipt

Mac at f92d665: 7/7 selection tests passed, SQL role replay no tools. Local and live Groq both selected c1, actual one-case tool execution and one dependency witness each. Groq ledger completed one request, 190+13=203 tokens (468 across three recorded requests). Added read-only paired receipt export with request digest and checkpoint/reference comparison; seven tests authored pending Mac. No new requests, no superiority claim, no deployment.

## SQL receipt serialization fix

Mac fd25a78: seven tests passed, real export failed request digest check. Corrected reconstruction to match canonical copy supplied by original hosted dispatcher. Added actual local dispatcher/reservation with mocked HTTPS regression and negative wrong-order test. Nine tests pending Mac; original records unchanged, no request replay or relaxed integrity check.

## Revision-scoped evidence memory

Mac e50bf3a: nine receipt tests passed, real receipt c8356916674c775db3d3c42b012d75d7024f87ef3c012cd3abd67887d2512eca verified matching action, evidence, reference and four citations. Added private local SQL receipt memory with exact scope keys, immutable Git citation revalidation, idempotent insertion and read-only recall. Eight tests authored, unexecuted. Dispatcher integration pending. No inference or deployment.

## Memory-aware dispatcher

Mac e786fc3: 8/8 tests passed, real import/recall returned one witness, four revalidated citations, no analysis or hosted calls. Added durable local dispatch with explicit historical recall, current runtime cache miss and real local execution, no silent historical fallback. Eight tests authored, unexecuted. No new provider calls or deployment.

## Typed multi-tool delegation

Mac a5a8f80: 8/8 memory dispatch tests and actual historical/current/replay outputs validated; same evidence and four citations, zero hosted calls. Added first SQL argument syntax probe and typed A2/A3/A4 budget-one delegation for two actual capabilities, nine tests authored pending Mac. No new inference, deployment or autonomous-agent claim.

## Consolidated multi-tool implementation

Mac a5a8f80: eight memory dispatch tests passed, both real paths and historical replay succeeded. 27b6332 delegation not yet pulled/tested. Added optional one-request Groq tool choice, compact redacted view, typed decision status and no fallback; default offline. Authored additional tests, not executed here.

## Consolidated acceptance batch

User requested one run instead of manual per-step validation. Added multi-tool hosted adapter, guarded DefectDojo v2 public scan plan/outbox, disjoint 40-file SQL experiment and offline-first acceptance runner for all Python suites and actual replay paths. All new implementation since 27b6332 remains unexecuted on Mac. Optional hosted and scanner flags are explicit, live external publication not included. No main/deploy/frontend changes. See consolidated-acceptance.md.

Added standalone read-only compact delegation receipt and included it in consolidated acceptance. Revalidates immutable source evidence, reconstructs request/usage for hosted mode, no application admission or provider call. No live tests executed in assistant session.

Added adaptive two-capability feedback loop with durable A2/A3/A4 messages, six fixture tests and real acceptance replay/resume; unexecuted locally. No hosted multi-round call.

## Verified consolidated checkpoint

Mac e27f660: both offline and --scan acceptance returned 78 passed, 0 failed, 0 blocked, 301 Python tests, 0 skipped. See docs/research/acceptance-2026-12-08.md. Added standalone consumer validator and read-only acceptance handoff collector; new code not covered by prior runs. Numeric disjoint scores pending actual artifact readback. No external request/deploy.

Mac 8e191fc: eight consumer tests passed and read-only handoff generated; actual disjoint 40-case scores documented. Added focused last-mile delegation gate, mocked HTTPS/real ledger regression checks and pre-dispatch completion token validation. New tests not yet executed by Mac or assistant. No hosted request or external publication initiated.

## Hosted multi-tool gate and additive workspace admission

Mac ebda1e0: 26/26 focused tests passed; live Groq selected t1 from eight tasks, actual dependency witness and four citations, request ledger verified 225+12=237 tokens, total across four requests 705. Receipt effc10205a85204f4d4e073488a3831ada662143c638c825ed83c6b7f91f107e. Added immutable scoped delegation receipt API, explicit publisher flag, Dockerfile/compose wiring, six new API tests and in-process real receipt admission gate. New code pending Mac. No frontend branch edit, live publication, additional inference or deployment.

Mac 7db521e: 30/30 workspace API tests, actual three receipts admitted, three idempotent replays, scope denials/human review/legacy collections unchanged. Added exploratory equal-budget review ranking on digest-bound saved scan, independent local evidence reproduction and separately prompted local A2/A4 decision mode (explicit loopback opt-in). 13 new tests authored, not executed; no new hosted calls or deployment.

Mac d994075: 19/19 tests, exploratory review yield 70->80% at ten and 55->60% at twenty, single promoted case. Local model not requested. Added prospective frozen 100-case confirmation (exclude 140 prior), and read-only exact DefectDojo import-history reconciliation. Nine new tests unexecuted; no hosted or remote Dojo requests.

Mac 8567dca: 20/20 tests and 100-case prospective scan scored; review yield 52->60% at 25, 60->64% at 50, +2 positive at each, no unflagged identifier witness. Frozen results recorded; stop extending SQL cohorts for R1. Added optional selected-scope metadata-only Gitleaks adapter, synthetic smoke, six fixture tests and consolidated release candidate gate with local read-only preflight. No live Gitleaks execution, generation or external publication. New code pending full regression.

Mac b038c47: full offline release regression 347 Python tests, 86 passed steps, 0 skipped/failed/blocked, 4 optional checks not requested. Added pre-publication DefectDojo hierarchy check inspired by upstream lifecycle model and seven focused tests; live validation remains pending.
