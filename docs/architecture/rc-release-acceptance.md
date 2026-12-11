# RC release acceptance manifest

Evidence reviewed against the [frozen roadmap](final-release-roadmap.md).
Each historical or synthetic receipt applies to its recorded revision, fixture and
environment. There are no waivers on record.

## Backend

| Gate | Status | Evidence and remaining acceptance |
| --- | --- | --- |
| B01 Recovered work | Accepted | dce497a records recovery of the four local source files and eight operator checks. The starting checkout d79cdb7 still had three tracked edits and the untracked audit repository module. The release work used a separate checkout and the reviewed recovery history. See [recovery](rc-recovery-b01-b02.md). |
| B02 Repository enrollment | Tested | dce497a and 98234d9 bind configured repo, base/head, restricted paths and scanner inputs. Registry and cross-repo denial have regression coverage. The integrated production registry remains owner-controlled. |
| B03 Scanner execution | Tested | Full-worker and retained receipts cover selected Semgrep, Bandit, PMD, Trivy SCA/IaC and separate restricted Gitleaks evidence. The public Java CodeQL cohort at c982e55 retained 12 diagnostics and incomplete coverage. See [batch acceptance](rc-batch-02-acceptance.md) and [companion replay](rc-companion-replay.md). |
| B04 Queue and recovery | Tested | The 4dfe9e3 matrix passed Python 3.10/3.12. Earlier Linux CI verified authenticated HTTP, host worker and container restart on authored state. This batch adds a restored database and new worker-process check. Uncertain remote dispatch requires review. |
| B05 Hosted tools | Tested | 31b3605 and 2316c3a retain native tool and Groq/Gemini evidence. The worker at 5d151af defaults offline and bounds hosted dispatch to eligible public cases. OpenRouter 429 and Alibaba 403 are recorded failures. Historical experiments are closed. |
| B06 Hamza delivery | Blocked | R6 at b2edab5 adds R5 course modules and fixtures. MCP protocol and Code as Action still need acceptance through the shared runtime. PRs #7–10 and #12 need review. |
| B07 Evidence and human review | Tested | c982e55 has 22 observations in 14 groups, with eight severity disagreements and human review required. Historical PR #6 had six ordinary cases, two reports and one independent currentness receipt. See [PR #6 rehearsal](real-pr-review-rehearsal.md). |
| B08 Unified deployment | Blocked | Real services, local authored audits and same-image team VPS restart/restore have scoped receipts. The combined release with the final teammate deliveries still needs acceptance. |

[Baseline regression 48657491345](https://github.com/Maaskk/penguin-code-governance/actions/runs/48657491345) · [Historical Linux deployment 48645381698](https://github.com/Maaskk/penguin-code-governance/actions/runs/48645381698)

## Ecosystem

| Gate | Status | Scoped evidence |
| --- | --- | --- |
| I01 DefectDojo | Accepted | 2ce3593 operator lifecycle and independent offline audit. Three imports, three reimports, exact finding sets, zero replay writes or automatic closure. See [receipt digests](rc-vps-checkpoint.md). |
| I02 OSV-Scanner | Accepted | 7094a67 retained fixture replay, 20 records grouped into 10 aliases. Pinned cache and fixture scope apply. |
| I03 Syft | Accepted | 7094a67 verifies retained fixture CycloneDX inventory, kept separate from Trivy advisory counts. |
| I04 Dependency-Track | Accepted | 706be39 CI run 48645381698, isolated service and exact synthetic BOM readback. Advisory freshness remains unverified. |
| I05 SpotBugs/FindSecBugs | Accepted | 2d7aa68 run 48642297532, authored trusted Java bytecode fixture using Java 17. |
| I06 Checkov | Accepted | 7094a67 replay matched native evidence for exactly two head checks. |
| I07 Zizmor | Accepted | 7094a67 verified retained workflow evidence. Workflow content was not executed. |
| I08 OPA/Conftest | Accepted | 7094a67 verified retained fixture projection and policy deny. Human approval remains separate. |
| I09 Cosign/in-toto | Accepted | 2d7aa68 run 48642297532, fixture signature and tamper rejection with disposable keys. |
| I10 ZAP | Accepted | 2d7aa68 run 48642297532, passive authored web fixture on an isolated network. |
| I11 OpenTelemetry | Accepted | Four actual local stage spans in the [retained receipt](rc-companion-replay.md). |
| I12 ScopeForge | Blocked | Exact product, version, license and supported interface remain unspecified. Owner must provide the contract or approve a waiver. |

[Companion CI 48642297532](https://github.com/Maaskk/penguin-code-governance/actions/runs/48642297532) · [Companion replay digests](rc-release-companion-batch.md)

## Release engineering

| Gate | Status | Evidence and blocker |
| --- | --- | --- |
| C01 Trusted PR status | Blocked | Dec 10 scan and comment succeeded historically. Scan run 48567865358 emitted metadata only. Legacy run 48568247035 then failed at artifact retrieval. f32f818 fails closed for public repositories on the legacy raw path. Final acceptance requires an authorized test PR on the integrated base-controlled policy. |
| C02 Private publication | Blocked | The new operator command binds the approved GitHub identity, merge base and worker digest to an independently verified seal. Controlled tests exercise real SQLite admission and scoped app readback with fixture scanner outputs and injected metadata. A separate live read verified PR #11 at b89e2d8 and rejected a stale identity. An authorized CI-to-team-VPS acceptance remains outstanding. Historical PR #6 used local operator admission. |
| C03 Immutable package and recovery | Blocked | Same-image team VPS restart/restore passed at 5f8880f (operator receipt) and 71900d5 (independently checked deployment receipt). Real Linux CI has two-image evidence. The owner-only launcher is ready, while the team VPS two-image receipt and final integrated target acceptance remain open. |
| C04 Final integration | Blocked | B06, B08, I12 and live C acceptance remain open. Browser acceptance and the frontend production switch follow C04. |

[Legacy failed publication 48568247035](https://github.com/Maaskk/penguin-code-governance/actions/runs/48568247035) · [PR #11](https://github.com/Maaskk/penguin-code-governance/pull/11) · [Issue #15](https://github.com/Maaskk/penguin-code-governance/issues/15)

## Integration order

The comparison used common ancestor 4dfe9e3. R6 at b2edab5 contains 34
course paths. Frontend at 2297de2 contains 27 React, design and contract
paths. Neither branch shared exact changed paths with the release patch.
Runtime requirements and the frontend API contract still need integration
review. Backend recovery at b89e2d8 overlapped the launcher and package
smoke. The release branch incorporates its containment and bounded startup
diagnostics.

1. Review the release draft against ossama/rc-backend-recovery. Recheck
   the exact base/head and file overlap. Keep PR #11 a draft until owner
   approval and review.
2. Review R6 with Hamza and validate the protocol and bounded execution
   through the shared worker/API. Confirm ScopeForge or record an owner waiver.
3. Obtain C01/C02 evidence on a dedicated authorized test PR and private
   destination. Resolve the first-start failure and obtain C03 evidence
   after separate operator consent.
4. Close C04 when the owner has accepted the outstanding receipts and
   decided any waivers. Finish frontend browser acceptance before its
   production switch and the final report, demo and source tag.

## Reproduce scoped validation

From the trusted checkout, create an independent test environment.

~~~bash
python3.12 -m venv /absolute/private/rc-venv
/absolute/private/rc-venv/bin/python -m pip --isolated install \
  --index-url https://pypi.org/simple -r requirements-course.txt \
  -r requirements-intelligence.txt -r requirements-telemetry.txt \
  fastapi==0.115.12 httpx==0.28.1 uvicorn==0.34.3
APPSEC_HOSTED_OPT_IN=no /absolute/private/rc-venv/bin/python -m unittest discover -s tests
~~~

For a specifically approved historical diagnosis, supply the recorded
private remote directory and the exact archived revision.

~~~bash
bash scripts/rc_vps_diagnose.sh AUTHORIZED_SSH_TARGET SSH_PORT PRIVATE_RUN_DIR HISTORICAL_REVISION
~~~

Re-use the accepted same-image receipts for their original scope.
A fresh isolated test of the final integrated release would require a
separate owner authorization and a clean exact reviewed checkout.

Require the appsec.rc-vps-smoke.v2 receipt with revision, source hash,
image ID, deployment receipt hash and matched service snapshots. Inspect
the private failure.json, runner.log, venv.log, install.log, smoke.log and
deployment/startup files where present. After an interruption, inspect
the exact generated resources before cleanup. Retain private receipts
and avoid shared image or volume pruning.

The smoke cleans its generated containers and tag. Retain a separately
reviewed immutable image for a later release. Compare the candidate and
previous image on disposable copies of the latest consistent backup
before an actual version rollback. Preserve post-release human events.
The [packaged Python rehearsal](release-rehearsal.md) documents prior
version compatibility on its eight-event fixture.

### Private publication

Run on the trusted destination with the independently reviewed engine
and a sealed job created under the authorized local scanner policy. Give
the approval JSON the fields repo, number, pr_id, repository_id, base_tip,
head, draft, merge_base and worker_sha256. Derive merge base independently
from the authorized mirror and obtain the worker digest by calling
app.product_pr.worker_identity on the approved engine revision. Supply a
read-only APPSEC_GITHUB_TOKEN in the operator environment only if needed.

~~~bash
python -m deploy.pr_admission --job /private/sealed-job \
  --database /private/isolated/audit.db \
  --trusted-identity /private/approved-pr.json --admit-private
~~~

Require admitted_current_at_check, two GitHub reads, one durable review
ID and scoped named account readback. Replay keeps the review ID and can
append a fresh currentness receipt. Inspect an incomplete result before
any new attempt. Public CI reports metadata only.

### Release checklist and defense

- Record Git revision, archive digest, OCI image ID and receipt hashes.
  The server uses a digest-pinned Python 3.12 base and exact direct
  FastAPI/Uvicorn versions. Apt and transitive Python dependencies
  resolve during the build. The image build is not fully reproducible.
- Use private separate state, named accounts, repository scopes, SSH
  forwarding to loopback, and a trusted host worker with the same
  database and separate worker state. Run the worker under the authorized
  service account with AUDIT_DB set, APPSEC_HOSTED_OPT_IN=no,
  PYTHONPATH=deploy:app, and python -m deploy.audit_worker --state
  PRIVATE_WORKER_DIR --watch. Use the restricted container settings in
  the packaged smoke. Set PENGUIN_OFFLINE=yes for the offline server
  and enforce the approved network policy.
- Adapter versions and upstream license sources are in
  [ecosystem CLI](rc-ecosystem-cli.md) and
  [companion batch](rc-release-companion-batch.md). Review SpotBugs and
  FindSecBugs LGPL obligations and CodeQL terms before redistribution.
  The inspected tree has no repository-wide LICENSE or NOTICE.
  Transitive license/SBOM inventory remains a final tagging task.
- For the defense, show scoped jobs and human review, then map the worker
  stages to evidence receipts. Use retained results for scanners and hosted
  models. Demonstrate private admission and post-review restore with synthetic
  data. Show incomplete CodeQL coverage and the remaining release gates.

## Final-delivery checkpoint

The next release patch makes raw publication unavailable on the release
branch and skips public scanning until the trusted base provides the
metadata projector. The default branch requires a separate owner action
on the containment PR. Do not infer default-branch protection from
this release patch or from successful fixtures.

The fixture-only Linux CI path uses two separately built immutable
images and authored evidence. It compares the previous and candidate
runtime on disposable database copies, retains review history and
requires the previous worker to complete a new job. Team VPS v2
acceptance and live private publication remain separate operator gates.
The private admission verifier also checks named reviewer/viewer
readback and cross-repository denial over explicit loopback.

| Gate | Status | Evidence or dependency |
| --- | --- | --- |
| F01 Workspace and jobs | Blocked | Classic workspace exists. The owner-reviewed frontend integration is outstanding. |
| F02 Findings, source and review | Blocked | The backend exposes scoped authenticated review and distinguishes unavailable source. The returned frontend must exercise those states. |
| F03 A1–A4 tools and activity | Blocked | The backend exposes its actual worker trace. Wire R6/R7 projections only after Hamza’s integrated acceptance. |
| F04 Inventory, provenance and external integrations | Blocked | Existing backend evidence has individual receipts. Each frontend view needs its exact API contract and unavailable behavior verified. |
| F05 Browser acceptance | Blocked | Await the integrated frontend, frozen-lockfile validation and authenticated browser runs at 1440, 1024 and 390 pixels. Cover loading, empty, error, 401/403/404/409, keyboard accessibility and safe exports. |
| D01 Technical report | Implemented | [French report draft](../release/DEFENSE-FR.md), pending final integration evidence. |
| D02 Defense and demo | Implemented | The draft includes a fixture-based demo and offline fallback. The final team review is outstanding. |
| D03 Source delivery | Tested | [Install and operation](../release/INSTALL.md), [dependency review](../release/DEPENDENCIES.md) and [proposed notes](../release/RELEASE-NOTES.md). The owner must settle redistribution and authorize the tag after gate closure. |

At the inspected heads the release patch has no common changed files
with R6 or the frontend delivery. R6 adds course analytics and MCP
with separate optional setup and no shared server/worker changes.
There is no published R7 head in the inspected repository. The frontend
contract anticipates immutable inventory/policy receipts, scoped
collaboration with version conflicts and explicit unavailable states.
Review those mappings with its owner. Do not enable its production path
or mark browser acceptance before the combined candidate is tested.

## Remaining independent and integration evidence

[Operator closure sheet](../release/OPERATOR-CLOSURE.md) lists C01/C02
approval and verification commands, team two-image recovery, and the
remaining owner decisions. [Integration readiness](../release/INTEGRATION-READINESS.md)
records the already exercised local interfaces and exact inputs still
needed. [Blind evaluation](../release/BLIND-EVALUATION.md) defines the
separate new comparison and its independent review requirements.
The historical OWASP and Juliet results remain unchanged.

The local guided demo and offline Scorecard projection are tested
independent tools. The MCP Inspector calls to the reviewed standalone
course seed succeeded and rejected an out-of-scope case. That result
does not close B06 or create a shared worker receipt. Final browser
acceptance and the integrated candidate remain gated on teammate
deliveries. No production, merge, live scanner, provider, waiver or
distribution approval is inferred from this work.

## Academic V1 combined candidate

The classic UI, loopback API, scoped queue, host worker and SQLite share
one release revision. HTTP course admission validates retained SARIF and
the public path list from an explicit read-only payload. The worker
checks the public receipt digest before starting the isolated MCP process.
MCP tool results and optional constrained guest aggregates are distinct
from the native evidence pipeline and from the reviewer's decision.
Record deployment, browser verification, restart and recovery against the
exact deployed image and commit. Historical acceptance remains bound to
its original revision. General R4 catalog binding, premium frontend
acceptance and independent blinded evaluation retain their separate gates.
