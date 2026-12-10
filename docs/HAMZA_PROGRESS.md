# Hamza workspace checkpoint Â· 2026-12-07

## Completed application integration workflows

Commits `853e6da` and `6ac8a6a` connect the publisher adapter, exact observation-to-case evidence associations, populated Agent Studio with receipt history, pipeline attempt ingestion/history, cursor-based activity, evidence-request responses, stable inbox snapshot pages and a grouped workspace navigation with evidence focus mode. Playwright 1.62.1 is pinned and the existing dashboard workflow now runs both browser journeys on disposable storage. No security engine source was changed.

The populated browser test loaded Ossama's actual `app/role_workflow.py` from pinned engine commit `cad89a9` into an ignored local test path. It executed coordinate against archived public scanner observations with unavailable source explicitly marked needs_review. No A3 callback, scanner or model was fabricated or executed. The coordinator's actual output went through the publisher transport and live FastAPI into SQLite, then appeared in Studio and linked case evidence. Pipeline failure is an explicitly authored test receipt. This is an application integration check, not a fresh engine benchmark or hosted-agent claim.

Exact final validation:
- `PYTHONPATH=.venv/linux python3 -m unittest discover -s tests -v` in Ubuntu: **37 tests passed in 7.316s**, exit 0.
- `node --test tests/dashboard.test.cjs`: **7 passed**, exit 0, with the documented jsdom reload diagnostic.
- `REVIEW_TEST_ENGINE_MODULE=.venv/engine-role-workflow.py .venv\\Scripts\\python tests/workspace_browser.py`: **both Chrome suites passed**, exit 0, Chrome 158.0.8127.108, no page errors. Checks populated Studio, exact evidence links, failed pipeline attempt, discussion and request resolution, activity, focus panels, stale reviews, retry-safe intake and 390px width.
- `git diff --check`: exit 0.
- `docker version`: exit 1 because Docker Desktop's Linux daemon pipe is absent. Container build remains unverified. GitHub-hosted CI configuration was updated but has not run in this branch's local validation.

Additional changed files: `deploy/publish_receipt.py`, `deploy/integration.py`, `deploy/workspace.py`, `deploy/workspace.html`, `tests/{test_integration_api.py,browser_workspace.cjs,browser_severity.cjs,workspace_browser.py}`, `package.json`, `pnpm-lock.yaml`, `.github/workflows/dashboard.yml`, screenshot and contract/progress documentation.

The application integration code is ready for team contract review. Operator publisher accounts, authorized Git checkouts and production wiring require coordinated setup. Real model streams, independently validated remediation outcomes and enforcement require engine/deployment evidence and remain outside this completed application path.

## Cross-repository inbox and execution receipt integration

Implementation commit `a04f0f7`. Inspected engine branch `cad89a9` and its role-workflow contract. Added a scoped, searched and paginated cross-repository inbox with assigned-to-me filtering. Added an application-side v1 receipt boundary, explicit publisher authorization, revision binding, compare-and-append versions, identical-publication replay and preserved receipt history. Agent Studio renders ingested A1â€“A4 results and their actual mode. No hosted execution or semantic-verification claim is inferred from admission.

The application contract is a proposal awaiting coordination with Ossama. See `docs/architecture/workspace-engine-ingestion.md` for supported fields and limitations. The existing human decision and pipeline publication contracts are preserved.

Validation:
- Full Ubuntu command `PYTHONPATH=.venv/linux python3 -m unittest discover -s tests -v`: 34 tests passed in 5.334s, exit 0.
- `tests/workspace_browser.py`: both Chrome suites passed, exit 0, browser 158.0.8127.108. Covers global inbox navigation, Agent Studio unavailable state and the prior collaboration, stale review, intake retry and severity workflows.
- API coverage includes two authorized repositories, filtering/pagination, inaccessible repositories, execution versions/replay, explicit publisher grant, viewers, cross-commit rejection and isolation from human history.
- `git diff --check` passed.

Changed files: `deploy/integration.py`, `deploy/server.py`, `deploy/Dockerfile`, `deploy/workspace.html`, `tests/test_integration_api.py`, `tests/browser_workspace.cjs`, `docs/architecture/workspace-engine-ingestion.md` and progress/continuation records. Current inbox computes authorized case projections before paging, so scale testing and indexing remain necessary. Agent Studio populated-state rendering is API-backed but only the empty state was exercised in Chrome in this slice.

## Retry-safe manual intake

Implementation commit `dc733f0`.

The report endpoint accepts an optional UUID `Idempotency-Key` header. A new SQLite table stores the key, authenticated actor, run, normalized payload digest and original finding ID in the same transaction as intake. Identical concurrent requests return one investigation. Reusing a key with different content returns 409. Authorization is checked again on every retry, including after access revocation. Requests without the header retain the earlier API behavior.

The submission form retains its attempt token after a failed response and generates a new token when the form content changes. This covers retries in the same open page. Persistence of unsent drafts across page reload remains future work.

Validation after this slice:

- Full Ubuntu suite, `PYTHONPATH=.venv/linux python3 -m unittest discover -s tests -v`: **32 passed in 9.261s**, exit 0.
- `tests/workspace_browser.py`: **both Chrome suites passed**, exit 0, Chrome 158.0.8127.108. The workspace test committed the first intake request then aborted its response, retried the same form, and verified the same token and exactly one persisted investigation.
- API tests cover simultaneous identical requests, changed payload, malformed UUID, repository denial and access revocation. Disposable local databases only.

Changed files for this slice: `deploy/workspace.py`, `deploy/workspace.html`, `tests/test_workspace_api.py`, `tests/browser_workspace.cjs`, and these continuation records.

Branch `hamza/r1-workspace` started clean at `1a70d93`. The primary application entry is `/workspace`. The existing report at `/?run=<run_id>` links to it. The workspace is served by FastAPI and uses the same SQLite database as the report service.

| Commit | Verified change |
| --- | --- |
| 3a7a8c0 | Serialize human events and compare expected versions. Apply named reviewer permissions and optional account repository scopes. |
| eceaa9a | Connect manual intake, lifecycle, decisions, discussion and assignments to the investigation room. Import optional workflow conclusions and show coverage separately. |
| 9e61ea8 | Add repository catalog, evidence explorer and verified source lookup for authorized observations. |
| 5f000d7 | Add command palette and assigned-work filter, require named accounts on workspace data routes, exercise both browser journeys with archived public SARIF. |

## Application contract

- Provision named reviewers and viewers with the existing accounts CLI and run with `PENGUIN_AUTH=accounts`. Repeat `--repo OWNER/REPO` to restrict a named account. Existing accounts without a scope have team-wide access. Password rotation preserves existing scope when no repo flags are supplied. This is a single-team service.
- Scoped `GET /api/runs` discovers runs. `GET /api/workspace/{run}` returns immutable run metadata, persisted case projections and their ordered human history. A case is identified by **both** the run ID and case ID. Deep links use `/workspace?run=...&case=...`.
- `POST /api/workspace/{run}/reports` creates an unverified engineer report bound to the selected revision. Report intake requires an existing published run. Machine observations remain separate.
- Human writes send `expected_version` from the selected case. A SQLite immediate transaction compares the version, authorizes the target, and appends one event with the authenticated actor and UTC timestamp. Stale writes return 409 and the current version. Legacy decisions count toward the first version. Historical missing timestamps remain unknown.
- Assignment, notes (comment or evidence request), and lifecycle use `POST /api/workspace/{run}/{case}/{assignment|notes|status}`. Decisions use the existing `POST /api/runs/{run}/findings/{case}/decision`. Anonymous tunnel identity cannot adjudicate. The previous report page submits the version too.
- Configure optional `REVIEW_SOURCE_CHECKOUTS` as a server-side JSON map of repository names to operator-provisioned read-only Git checkouts. Source GET takes a run/case/observation index, resolves the stored path and revision, and calls Ossama's existing lookup and independent verification. Source absence yields 503. No checkout selection or filesystem path is accepted from the browser.
- The existing successful-scan publication path includes the Actions conclusion, run ID, repository and revision from the retrieved run. SQLite stores optional receipts separately from report identity. Older reports show unavailable pipeline status. Head/base scanner receipts remain independent of workflow success. The screen makes no release approval from those records.

## Validation

| Command | Result |
| --- | --- |
| `python3 -m unittest discover -s tests -v` on unmodified baseline in Ubuntu | 25 passed, exit 0 |
| `PYTHONPATH=.venv/linux python3 -m unittest discover -s tests -v` on final code in Ubuntu | 31 passed in 4.511 s, exit 0 |
| `node --test tests/dashboard.test.cjs` | 7 passed, exit 0. jsdom emitted its existing unsupported-navigation diagnostic for reload. |
| `.venv\Scripts\python tests/workspace_browser.py` with Playwright and Chrome | Both workspace and legacy severity journeys passed, exit 0, Chrome 158.0.8127.108. Legacy evidence remained Semgrep error and PMD warning, suggestion error, adjudication note, zero page errors. |

Use FastAPI 0.115.12, httpx 0.28.1 and Uvicorn 0.34.3 for reproduction. The browser runner uses an ephemeral loopback port, disposable database, generated test credentials, the repository's public R0 SARIF and a deliberately absent base scan. Set `PLAYWRIGHT_MODULE` and `CHROME_BIN` when using an external local Playwright installation. Optional `WORKSPACE_SCREENSHOT` captures a full-page image. [Verified browser fixture](workspace-fixture.png).

The browser journey exercises keyboard search/navigation, filter and empty results, observation deep link, unavailable source, two open reviewers, intake, persisted discussion, restricted accounts and 390px layout. API tests race two HTTP writes, check scoped reads and every mutation, validate a real commit-bound Git citation and check report identity with an optional pipeline receipt. Native Windows was unsuitable for the complete inherited suite due to POSIX planner and archive behavior. Ubuntu reproduced the full baseline.

Changed files: `.gitignore`, `.github/workflows/dashboard.yml`, `.github/workflows/publish.yml`, `app/review.html`, `deploy/{Dockerfile,accounts.py,server.py,store.py,workspace.py,workspace.html}`, `tests/{browser_severity.cjs,browser_workspace.cjs,test_workspace_api.py,workspace_browser.py}`, `docs/{workspace-fixture.png,HAMZA_PROGRESS.md,HAMZA_NEXT.md}`.


## Intelligence checkpoint Â· 2026-12-09

Active engineering branch hamza/r1-intelligence, based on accepted cfe7e5d. Implementation d92d547 adds immutable catalog-linked CPE snapshots, exact read-only lookup, supported dependency assessments and deterministic verification. Final consolidated Linux acceptance passed 53 tests with zero skips. The benchmark used 1,000 authored CPE records. Full-suite inherited delegation failures and a checkout line-ending error are recorded in docs/HAMZA_INTELLIGENCE_HANDOVER.md. Live feed and accepted large-catalog validation remain blocked by local storage and an official metadata timeout. Architecture, limitations, commands and source manifests are committed with the handover.
Draft PR #7 is open into integration/r1-platform under HamzaElhaddaji. The current branch is clean after delivery. The latest integration merge-tree check completed without conflicts.

## Intelligence R2 checkpoint Â· 2026-12-09

Active branch: `hamza/r2-intelligence-quality`, checkout and all new environments/cache/artifacts on D:\Downloads\Penguin. Preserved both C: checkouts and previous frontend work. Reviewed R1 tip 633e1f9 was merged with pinned integration dbfc12ab in fa71ae7 without conflicts. Core fixes 36ac704, resource/source work e4d3c35, admitted report binding and escaped CPE normalization 9d7b76e.

Implemented R2-01 through R2-07: v2 advisory identity aggregation, malformed OSV handling/PURL correspondence, exact reviewed mapping and independent environment comparators, honest source attribution, immutable SQLite batches, bounded source profiles and metadata probing, correct interval boundaries/explicit versions. Added authored inventory->assessment->verification, scale/recovery runner, actual integration-suite inventory and bounded CERT-FR refresh. Shared runtime, catalog/parser, deploy, frontend and workflows remain byte-equivalent to pinned integration.

Final dedicated acceptance: **99 tests, 0 failures/errors/skips, 14.430 s** at 9d7b76e; supplied vectors **28/28**. Integration at 36ac704: **40 suites, 220 tests, 213 passed, 7 JDK skips, 0 failures/errors, 248.489 s**. Authored scale 1k/10k/100k completed, with recovery/previous preservation verified; peak RSS 31,203,328 bytes. Authored example independently verified and rejected five tamper categories. This is not official-feed or operational admission acceptance.

See docs/HAMZA_R2_HANDOVER.md, docs/architecture/dependency-assessment-v2.md and docs/research/hamza-intelligence-r2/ for exact changed-file inventory, source hashes, bounded logs, receipts, scale measurements and remaining items. Full official archives still require consent and independent META/chunk integrity interpretation. No merge, production deployment, model calls or paid configuration.

Delivery: [draft PR #8](https://github.com/Maaskk/penguin-code-governance/pull/8) opened under HamzaElhaddaji. Current target 764681f has a conflict-free read-only merge-tree check; test evidence remains pinned to dbfc12ab. No merge or deployment.


## Intelligence R3 checkpoint · 2026-12-10

Active branch: `hamza/r3-intelligence-readiness`, created from exact R2 delivery 36f3f6928d4c5c918ccad194d6f00ef8819dd6c7. Implementation checkpoints: 0a65d13 (H12–H15 hardening and offline runner), 0ffa531 (sparse/header bounds and portable checks), 6edf0c0 (correct Windows identity timestamp semantics). All new storage remains on D:.

R2 baseline rerun: **99 tests, 0 failures/errors/skips, 23.795 s**. Current Linux test run at 6edf0c0: **136 tests, 0 failures/errors/skips, 18.807 s**, including all 28 R2 and 24 R3 vectors. Native Windows portable snapshot checks: **2 passed, 0 failures/errors/skips, 0.295 s**. The complete offline command additionally runs authored 1k/10k/100k import/recovery/hash measurements and retained/inventory examples; exact receipt and per-file/log/source hashes are in docs/research/hamza-intelligence-r3/acceptance.json.

Implemented collision-safe typed identities, explicit versioned withdrawal/as-of semantics, finite snapshot size/sparse/header/sidecar guards and cleanup, independently verified retained-byte OSV envelopes, stricter authored archive handling and an offline reproducibility command. Shared catalog/runtime/platform bridge, frontend, deployment and workflows are unchanged. Historical R1/R2 evidence remains intact.

Read docs/HAMZA_R3_HANDOVER.md and docs/architecture/intelligence-readiness-r3.md for exact compatibility changes, proof limits, preview feedback and remaining official-source blockers. No full official archives, current operational gate, real private reports, model calls, merge or deployment are claimed.

R3 delivery: [draft PR #9](https://github.com/Maaskk/penguin-code-governance/pull/9), under HamzaElhaddaji. Read-only current-base 161f11c merge-tree check passed; no operational execution, merge or deployment. Tested implementation remains 6edf0c0. Historical progress prefixes were verified byte-for-byte against R2.


## Intelligence R4 checkpoint · 2026-12-10

Separate worktree D:\Downloads\Penguin\workspaces\penguin-r4-intelligence, branch `hamza/r4-intelligence-evidence`, exact R3 base 91c1ff8373193f40175ac4b9e9f6f0b89305d97c. H16–H19 add isolated coverage/conflict evidence, local feed-manifest preflight, pure A3/A4 guidance, exclusive evidence publication and offline acceptance.

Tested implementation 108764aa5562cc23fd80438c9d083b21bb2a4ae0: **195 tests across 20 suites, 0 failures/errors/skips** (unchanged R3 136 + R4 59). All 59 R4 and previous 52 review vectors reran successfully. Actual 1/10/100/1000-entry measurements completed; 1000 entries took 65.752211 s with 2,865,000 summed tool-output bytes. All 258 tested code-file hashes match the immutable revision.

Original R3 policy, tests, source and evidence remain unchanged. No active platform, frontend, deploy, CI, agent runtime, accepted catalog or review storage changes. No official downloads, network/model requests, private reports, machine-wide configuration changes, merge or deployment. See docs/HAMZA_R4_HANDOVER.md and docs/research/hamza-intelligence-r4/ for exact reproduction, limits and independent-review evidence.

R4 delivery: [draft PR #10](https://github.com/Maaskk/penguin-code-governance/pull/10) targets the R3 branch under HamzaElhaddaji. Tested implementation 108764a; documentation checkpoint d0a235f. No merge or deployment.
