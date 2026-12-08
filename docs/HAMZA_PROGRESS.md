# Hamza workspace checkpoint · 2026-12-07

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

Implementation commit `a04f0f7`. Inspected engine branch `cad89a9` and its role-workflow contract. Added a scoped, searched and paginated cross-repository inbox with assigned-to-me filtering. Added an application-side v1 receipt boundary, explicit publisher authorization, revision binding, compare-and-append versions, identical-publication replay and preserved receipt history. Agent Studio renders ingested A1–A4 results and their actual mode. No hosted execution or semantic-verification claim is inferred from admission.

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


## React migration checkpoint · 2026-12-08

Branch hamza/r1-react-workspace from the approved c28ac7c. The inherited Ubuntu suite ran 201 tests, 157 passed and 44 skipped (exit 0). All 7 root Node tests passed. Both inherited Chrome journeys passed against disposable storage.

Phase 01 and initial investigation slice: frontend/ contains the React TS build, authenticated inbox, URL filters, run and case routes, evidence and review inspector. deploy/server.py and deploy/workspace.py serve the optional bundle and preserve the classic application. No schema change. tests/browser_react.cjs and tests/workspace_browser.py cover the new route. Reference review and rendered screenshots are in docs/design/.

Commands: pnpm --dir frontend run build (strict TypeScript and Vite, exit 0), node --test tests/dashboard.test.cjs (7/7), REVIEW_TEST_REACT=1 python tests/workspace_browser.py (all three Chrome suites passed). React checked persisted decisions, a real two-tab conflict with draft retention, source unavailable, direct reload, keyboard dialog, horizontal overflow at 1440/1024/390 and automated axe WCAG A/AA rules on the room. Data came from the archived public development SARIF. No hosted model request. Frontend dependency audit found one low development dependency advisory in esbuild.


## R1 React implementation and acceptance · 2026-12-08

Foundation commit f0a7789 on hamza/r1-react-workspace. Frontend source, lockfile and build settings are under frontend/. The previous prototype and portable report are still accessible. Screenshots are public development-fixture renders at 1440×900, 1024×768 and 390×844.

| Phase | Implemented and exercised | Remaining boundary |
| --- | --- | --- |
| 01 Foundation | Authenticated SPA, URL routes, keyboard palette, scoped scan selector, classic bookmark translation, opt-in entry and rollback | Shared-device account changes require reauthentication |
| 02 Investigation | Scoped paginated inbox, four severity meanings, versioned review, retained conflicting draft, verified Git excerpt in lazy Monaco, history and responsive widths | Exact-revision diff requires a verified pair |
| 03 Repository and evidence | Searchable scoped catalog, per-repository scan history, indexed observation links and exports | Inventory artifact reader awaits producer contract |
| 04 Collaboration | Versioned assignments, notes, requests and responses, activity cursor and idempotent intake. React retry after dropped 201 verified with the same UUID | Pre-scan onboarding and attachments deferred |
| 05 Intelligence | Separate deterministic and hosted receipt views, exact observation associations, research cohort table with denominators, digest and revision binding | Historical hosted envelope unavailable on this base for populated browser acceptance |
| 06 Delivery | Failed-attempt history, GitHub attempt links, revision overview, ASVS evidence links and coverage receipts | Enforcement, exceptions and verified remediation need reviewed producer contracts |
| 07 Interoperability | Inspected newer integration adapter and documented required scoped outbox contract | Shared adapter coordination and a disposable Dojo instance pending |
| 08 Verification | Browser, API, dependency audit, local volume measurement and screenshots | Docker build, screen-reader audit and integration CI pending |

Changed backend files are deploy/server.py (SPA and scoped run filter), deploy/workspace.py (opt-in entry), and deploy/integration.py (catalog, identity, scoped research, bounded inbox page accumulation). deploy/Dockerfile and .github/workflows/dashboard.yml build the frontend. tests/test_workspace_api.py, tests/browser_react.cjs, tests/workspace_browser.py, tests/workspace_volume.py and frontend/tests contain the verification work. No database schema migration.

**Verified commands**
- Ubuntu: PYTHONPATH=.venv/linux python3 -m unittest discover -s tests -v ran 203 tests, 159 passed, 44 skipped, exit 0. The last run took 14.238 seconds.
- Root: node --test tests/dashboard.test.cjs passed 7/7, exit 0.
- Frontend: frozen offline installation and production build passed. pnpm --dir frontend test passed 2/2. pnpm --dir frontend run lint passed. pnpm --dir frontend audit reported no known vulnerabilities after updating the editor, sanitizer and bundler.
- Chrome: tests/workspace_browser.py with REVIEW_TEST_REACT=1 and REVIEW_TEST_ENGINE_MODULE=app/role_workflow.py runs three suites. Disposable public development SARIF, deliberately missing baseline, an authored Git source citation and a synthetic failed pipeline receipt. No model calls. The browser checks include scoped source, original severity, conflict preservation, retry after dropped submission response, research artifact, deterministic Studio, pipeline failure, empty-scope access, three viewport widths and automated axe rules on the investigation room.
- Ubuntu: python3 tests/workspace_volume.py measured 9 authenticated reads, 62.9 ms median and 76.0 ms maximum, SQLite 3.45.1, x86-64 Intel family 6 model 126 host. Fifty reports with 50 cases each, 40 visible reports, page offset 750, limit 25. Query still folds each visible report and performs one event read per report; only the requested page is accumulated. This is a local measurement.
- Disposable SQLite online backup/restore rehearsal passed integrity and row checks. Docker Desktop Linux engine pipe unavailable. Container build and remote CI remain unverified.
Verified application checkpoint a97a198. Git author Hamza El Haddaji. Final three-suite Chrome run exited 0 with the patched bundle. The scoped research and repository API regression suite exited 0.
