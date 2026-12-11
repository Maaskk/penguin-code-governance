# Independent product review: security workspace frontend

This file records the original frontend delivery against its older RC. For the integrated Academic V1 contract and operating instructions, see [the frontend README](../../frontend/README.md) and [the release install guide](../release/INSTALL.md).

Base: branch `team/frontend-r1` at `2297de2` (RC backend `4dfe9e3` plus 27 React/design files from `ossama/r1-design-review` at `de018c9`). Every file and line reference below was checked against that commit (prototype files) or the current checkout (backend files under `deploy/`, unchanged by this branch).

Labels used in this review:

- **Defect**: something that is wrong today. A user gets a broken page, a wrong number, or a misleading label.
- **Suggestion**: an improvement inside the agreed scope.
- **Scope change**: new capability or contract. Needs owner approval before anyone builds it.

## 1. What the project is

It is a review workspace for static-analysis results, not a scanner dashboard. Several SAST tools (semgrep, PMD, bandit, CodeQL, gitleaks, plus dependency tools) produce SARIF and companion artifacts for one exact revision. A trusted importer publishes them as an immutable report bound to repository, commit and artifact digests. Four deterministic roles (A1 Launch, A2 Correlate, A3 Investigate, A4 Report) group the raw observations into review cases. They check severity disagreement, route source tools and map OWASP ASVS requirements, but they never decide anything. Named human reviewers then record decisions, notes, evidence requests and assignments in an append-only history that sits beside the scanner evidence and never overwrites it.

The product's value is trust in a narrow claim: "this scanner said this, about these bytes, at this revision, and this person decided that." The frontend's job is to keep those four things visibly separate and never imply more than the backend recorded.

## 2. Strongest capabilities (worth protecting)

1. **Immutable evidence with provenance.** Each observation carries `source_ref` (SARIF artifact SHA-256 plus a JSON pointer) and `location_index`. `store.publish` refuses observations that are not bound to the head artifact (`deploy/store.py`, coverage block). The UI can always point at the original record.
2. **Coverage receipts that make silence explicit.** Base and head receipts per tool record `sha256`, `issues` and `results_read`. A tool with diagnostics is `incomplete`, and the store rejects a report whose status contradicts its receipts. Few tools refuse to let "no findings" stand in for "scanner did not run".
3. **Versioned optimistic writes.** Every review mutation carries `expected_version`. `save_event` takes `BEGIN IMMEDIATE`, compares versions and returns 409 with the current version (`deploy/workspace.py:136`). Lifecycle rules are enforced on the server: you cannot mark a case reviewed without a decision (`:147`), and you can only assign it to a reviewer who has repository access (`:145`).
4. **Scope concealment.** A repository scope is applied through a context variable set per request (`deploy/server.py:51`, `deploy/store.py:16-21`). Unauthorized runs return 404 rather than 403, so their existence is not revealed.
5. **Secret restriction.** Files with a gitleaks candidate in any authorized report of the same revision get no source (`deploy/workspace.py:211`) and no model assistance (`deploy/server.py:134`). Restricted secret reports must stay separate and incomplete (`deploy/store.py`, publish checks).
6. **Durable, verifiable worker.** Audit jobs move through four stages, and each checkpoint is stored with its digest. `steps()` rejects any mismatch, and the trace and integrations routes return 409 when that happens (`deploy/audit_jobs.py`). Recovery is refused when model dispatch is uncertain (`:176`). The queue is bounded (`:78-79`). Hosted inference is opt-in, and enrolled repositories are forced offline (`:72`).
7. **Idempotent intake.** Engineer-reported findings use an `Idempotency-Key` UUID. A replay with the same content returns the same case, and a replay with different content returns 409 (`deploy/workspace.py:174-193`).

## 3. What is validated and what is pending

| Area | Status | Basis |
| --- | --- | --- |
| Scanner normalization, correlation, human review API, exports | Validated | RC CI 151/151 on Python 3.10 and 3.12 (status snapshot 2026-12-10); exercised locally in this branch against `frontend/scripts/dev_backend.py` |
| A1-A4 durable worker, offline | Validated | Local job drained to `review_ready` with four digest-checked checkpoints and 0 model requests |
| Exact source citation | Validated | Local synthetic Git checkout: 200 with blob, SHA-256 and citation id. Unmapped repository: 503. Secret file: 403 |
| Catalog and dependency reads | Validated (fixture data) | Synthetic CWE/ASVS/KEV catalog and CycloneDX/Trivy fixtures from the unit tests |
| Ecosystem tools (DefectDojo, Dependency-Track, OSV, Syft, SpotBugs, Checkov, Zizmor, OPA, Cosign, ZAP, OTel) | Accepted in isolated fixture profiles only | The job integrations route reports them as `operator_profile_only` or `not_requested`. There is no live per-job connection |
| ScopeForge | Blocked | `interface_unspecified`; no repository or interface exists |
| R5 MCP/analytics (PR #12) | Standalone only | Not wired into the RC worker |
| R6 typed runtime receipts | Pending | No route exists yet |
| Serving the React bundle | Not implemented | See defect D6 |
| Trusted CI publication, VPS acceptance, production approval | Pending | Out of scope for this branch |

PR reviews, hosted-claim, delegation and product-review receipts have read routes but had no local data. They were checked only in their empty states.

## 4. Defects in the seeded prototype (2297de2)

| # | Defect | Reference | Effect |
| --- | --- | --- | --- |
| D1 | Repository list calls `/api/workspace/repositories/all`, which does not exist | `frontend/src/Repositories.tsx:10` | Page always fails (404) |
| D2 | Settings calls `/api/workspace/context/me`, which does not exist | `frontend/src/Repositories.tsx:65` | Account page always fails |
| D3 | Research tab calls `/api/workspace/{run}/research`, which does not exist | `frontend/src/Artifacts.tsx:256` | Tab always fails |
| D4 | Scan history sends `repo=` to `/api/runs`, but `runs()` takes only `limit` and `offset` (`deploy/server.py:82`), and FastAPI silently drops the extra parameter | `frontend/src/Runs.tsx:16` | **Misleading**: the "repository" page shows every repository's scans under one repository's heading |
| D5 | Inbox severity filter sends `priority=`, which `all_work` does not accept (`deploy/integration.py:35-38`) | `frontend/src/Queue.tsx:10,44-45` | The filter looks applied but changes nothing |
| D6 | Sidebar links to `/workspace/classic`; README documents `REVIEW_REACT_WORKSPACE`, `/workspace/classic` and serving at `/workspace/app/`. None of these exist in `deploy/server.py`; the classic UI is at `/workspace` (`deploy/workspace.py:152`) | `frontend/src/main.tsx:98`, `frontend/README.md:10,12` | The fallback link is a 404, and the bundle is never served by the RC |
| D7 | Baseline lint fails: Prettier reports `main.tsx`, `Queue.tsx`, `Room.tsx`, `style.css` | `pnpm --dir frontend run lint` at 2297de2 | CI gate red before any change |
| D8 | Monaco editor (the `monaco-editor` package is about 81 MB unpacked, plus worker setup and inline-style CSP needs) is used to render a citation that the server caps at 4 lines (`line-3..line`, `deploy/workspace.py:219`) | `frontend/src/SourceEditor.tsx:2-3`, `frontend/src/Room.tsx:4` | Large dependency and CSP surface for a 4-line read-only excerpt |
| D9 | Severity filter, row density and status all share one unlabeled filter bar. Severity is shown as the raw SARIF level with no indication that it comes from the machine | `frontend/src/Queue.tsx` | Reviewers can mistake scanner priority for an adjudicated severity |

All nine are fixed or removed in this branch (section 8).

## 5. Backend and API observations

These are not frontend defects. They limit what any UI can show honestly. Proposed contracts are in section 7.

1. **`/api/runs` field naming.** `findings` is `json_array_length(body,'$.reviews')` (`deploy/server.py:87`): the number of grouped review cases, not raw observations. The new UI labels it "Review cases".
2. **`/api/runs` has no total and no repository filter** (`deploy/server.py:82`). Repository grouping and scan history must page through all runs on the client. The new UI caps this at 1,000 runs and shows a notice when the cap is hit.
3. **The inbox is thin.** `all_work` returns only `id, title, status, owner, version, priority, proposed_severity` plus run, repo and commit (`deploy/integration.py:57`). It has no file, line, tool, rule family or decision, no priority filter and no sort. Search runs over title, file, owner and family (`:55`), so a user can match on a field the result does not return. Each request also rebuilds every case in every authorized report (`:50-58`), which will not scale past small pilots.
4. **No identity endpoint.** The account name and reviewer capability are only returned inside a run projection (`deploy/workspace.py:169`). With zero authorized runs the UI cannot say who you are.
5. **No reviewer directory.** Assignment validates the owner on the server (`deploy/workspace.py:145`), but nothing lists eligible reviewers. The new UI suggests names already seen in history and relies on the server's 422.
6. **Citation window.** Source is limited to `line-3..line` (`deploy/workspace.py:219`). That is safe, but it hides the sink's continuation and the function signature. A bounded symmetric window, for example ±6 lines capped at 80 (the GitEvidence limit), would help reviewers without widening the trust model.
7. **`assist` authorization.** `POST /api/runs/{key}/findings/{fid}/assist` (`deploy/server.py:131`) has no `require_reviewer`. In accounts mode, non-reviewers are blocked by the method check in `deploy/accounts.py:82`. In tunnel mode, every tunnel user can trigger a model request and write an `advice` event. It also calls a model endpoint (`:156`). Consider an explicit reviewer check and a feature flag.
8. **Catalog routes and scope.** `intelligence` and `dependencies` call `store.read(key)` (`deploy/catalog_api.py:72,113`), not `authorized_report`. Scope still applies, because `read` uses `scope_clause()` (`deploy/store.py:161-163`) and the context variable is set per request (`deploy/server.py:51`). This is correct today, but the pattern is fragile: the protection lives in shared state, not at the call site.
9. **Tunnel mode returns 403 for catalog and product reviews** (`deploy/catalog_api.py:14-15`, `deploy/product_review_api.py:54`), and the whole `/api/workspace/` prefix also requires named accounts there (`deploy/server.py:48`). The React workspace is therefore accounts-only. That is acceptable, but it should be documented.
10. **Host and origin.** `TrustedHostMiddleware` allows only `localhost`, `127.0.0.1` and `[::1]` (`deploy/server.py:33`), which matches the SSH-tunnel design. The cross-origin POST guard compares `Origin` netloc with `Host` (`:40`). A Vite dev proxy must therefore keep `changeOrigin: false`, and it does.
11. **HTTP Basic cannot sign out.** The browser caches credentials (`WWW-Authenticate`, `deploy/server.py:44`). The UI says so plainly instead of offering a fake sign-out button.
12. **Job control parameter.** `expected_version` for `/{job}/{action}` is a query parameter, not a body field (`deploy/audit_jobs.py:164`). That is easy to get wrong. The UI follows the contract as written.
13. **PR and currentness routes declare themselves historical** (`deploy/pr_api.py:34,64`). The UI keeps that label everywhere and never shows them as a live status.

## 6. Security and privacy review of the frontend

| Risk | Handling in this branch |
| --- | --- |
| Credentials in browser storage | None. Credentials stay in the browser's Basic-auth cache. `localStorage` holds only display preferences (density, source wrap, reduced motion) under one key (`frontend/src/lib/prefs.ts`) |
| Fixture or private data in the bundle | None. The bundle contains code only, and every value comes from same-origin API reads. The disposable harness writes fixtures to a temp directory outside the bundle |
| Cross-origin requests | All requests are relative and same-origin with `credentials: "same-origin"`. The only external links are user-initiated: requirement sources, catalog origins and GitHub Actions attempt URLs built from validated `owner/name` |
| Restricted source | The UI requests source for every observation and lets the server decide. A 403 renders a distinct "Source restricted" state, and the model-assist action is hidden for gitleaks observations. The UI never fetches or displays the secret file and never retries to get around the 403 |
| Unverified source shown as evidence | Never. A 503 renders "Source not verified" with the original scanner record as fallback, and no code block is drawn |
| Stale responses overwriting newer state | Every read aborts when its path changes, and requests time out after 20 s |
| Lost writes | 409 keeps the draft in memory (never persisted), reloads the case and shows the server version. The reviewer re-submits on purpose |
| Duplicate submissions | Intake reuses its idempotency key while the content is unchanged |
| Over-claiming authorization | Write controls are hidden for viewers, but the server stays the authority. The journey test confirms a viewer POST returns 403 |
| Hosted inference | Job launch defaults to offline. Hosted requires an explicit consent checkbox and is impossible for enrolled profiles |

The remaining risk is outside the frontend: anyone with tunnel access in tunnel mode can call `assist` (observation 7).

## 7. Prioritized improvements

### Frontend, done in this branch

| Priority | Item | Type |
| --- | --- | --- |
| P0 | Remove calls to the three nonexistent endpoints (D1-D3). Replace them with derived data and labelled limits, or with an explicit "Not available in this release" state that names the required contract | Defect |
| P0 | Remove the fake repository and priority filters (D4, D5). Filter on the client over fully loaded data, or drop the control | Defect |
| P0 | Fix the classic fallback link to `/workspace` (D6) | Defect |
| P0 | Lint clean; typecheck strict (D7) | Defect |
| P0 | Three-pane investigation room: observations rail, verified source with the reported line marked, the immutable scanner claim, machine context labelled "proposals, not decisions", and a reviewer inspector with all five versioned mutations and the append-only history | Suggestion |
| P1 | Replace Monaco with a plain, accessible excerpt and drop the dependency (D8) | Suggestion |
| P1 | Every screen maps to a real route or an explicit pending state. Explicit 401/403/404/409/422/429/503/timeout copy (`frontend/src/lib/errors.ts`) | Suggestion |
| P1 | URL-backed filters, selection, tabs and paging. Inbox paging freezes the `through_event`/`through_report` snapshot so rows do not shift | Suggestion |
| P1 | Keyboard: inbox `j`/`k`/arrows/Enter, observation rail arrows, `/` for search, ⌘K page palette (navigation only) | Suggestion |
| P1 | Audit job launch, detail, cancel and recover with versioned control. Four-stage timeline from recorded checkpoints; durations shown only where `duration_ms` was measured | Suggestion |
| P2 | Responsive: inspector below the evidence on tablet, stacked layout and off-canvas navigation on phones, no horizontal page scroll at 390 px | Suggestion |
| P2 | Disposable backend harness and Playwright journey with axe checks (`frontend/scripts/dev_backend.py`, `frontend/tests/browser/journey.mjs`) | Suggestion |

### Backend proposals for Ossama (not implemented here)

| Priority | Contract | Rationale | Type |
| --- | --- | --- | --- |
| P0 | Serve the bundle: `GET /workspace/app/{path}` returns a file from `deploy/frontend-dist` or falls back to `index.html`, behind `REVIEW_REACT_WORKSPACE=1`. Keep the classic UI at `/workspace` and `/?run=`. Add `deploy/frontend-dist` to the Dockerfile `COPY`. The harness `mount_bundle()` is a working reference of about 15 lines | Without this the frontend cannot be used in the RC at all | Defect (README promises it) |
| P1 | `GET /api/workspace/context/me` → `{user, role, can_review, repos: [...] \| null}` | Identity and scope without a run; settings and empty states | Scope change |
| P1 | `GET /api/workspace/reviewers?repo=owner/name` → `[{name}]` (reviewers with access) | Assignment without guessing; the server already validates (`deploy/workspace.py:145`) | Scope change |
| P1 | `/api/runs`: add `repo`, `total`, and rename or alias `findings` to `review_cases` | Correct counts; removes client-side paging over all runs | Suggestion |
| P1 | Inbox: add `file`, `line`, `tools`, `family`, `decision_status` to items; accept `priority=` and `sort=priority\|recent` | A useful worklist without N extra run reads per page | Suggestion |
| P2 | `GET /api/workspace/repositories?q=&offset=&limit=` → `{items:[{repo, runs, revisions, latest_run, latest_commit}], total}` | Repository list at scale | Scope change |
| P2 | `GET /api/research/cohorts` (archived, public, read-only) → cohorts with method, n, TP/TN/FP/FN, artifact SHA-256 | Research lab without embedding data in the bundle | Scope change |
| P2 | `GET /api/workspace/{run}/release-evaluations` returning `release-evaluation.v1` records (shape in `docs/architecture/frontend-contracts-r1.md`) | Release state beyond "not approved" | Scope change |
| P2 | Explicit `require_reviewer` plus a feature flag on `assist` | Observation 7 | Suggestion |
| P2 | Symmetric bounded citation window | Observation 6 | Suggestion |
| P2 | R6: `GET /api/workspace/{run}/runtime-receipts` (typed, read-only) | Agent Studio already reserves a pending slot for it | Scope change |

## 8. What to remove or simplify

- **Monaco**: removed. A 4-line, read-only, verified excerpt is better served by a `<pre>` with line numbers that screen readers and copy-paste handle correctly.
- **Navigation**: the 21-screen checklist became 14 grouped entries (Work: Overview, Inbox, Repositories, Scans, Pull requests, Activity. Analysis: Agent Studio, Intelligence, Dependencies, Research. Governance: Reports & ASVS, Integrations, Release & policy, Settings). Per-scan screens (evidence, coverage, jobs, receipts, pipeline, dependencies, ASVS, intake) are tabs of the scan page, and the investigation room and job detail are deep links. No screen exists only to fill a slot.
- **Prototype tab soup**: the run page mixed "Investigations / Evidence / Coverage / Overview / Compliance / Agent Studio / Research / Pipelines / Submit report", with Coverage dumped as raw JSON. Tabs are now ordered by the review flow, Coverage is a receipt table, and Research moved out of the run (it was never per-run data).
- **Local-model assist**: kept only because the classic workspace offers it. Its value is doubtful: a 0.5B local model picks one of 2-4 fixed questions. Its output is labelled as a model question, it is hidden for restricted files, and it is not offered to viewers. Consider removing it before release.
- **Product name**: keep "Security workspace". If a name is wanted, one neutral proposal for approval is "Casefile", which describes the evidence-and-decision record without implying verification. Do not use "Penguin" in the UI. The server's Basic-auth realm still says `Penguin Review` (`deploy/server.py:44`). Changing that is a backend decision.

## 9. UX concerns and design decisions

1. **Green means verified bytes, nothing else.** The verified-source badge is the only green element. "Complete" receipts, "success" pipelines and policy "allow" are neutral. They are recorded facts, not verification, and a green "complete" would read as "safe".
2. **Machine and human stay apart.** Scanner priority is always labelled as the scanner's (glyph shape plus text, never color alone). Machine context (ASVS assessment, correlation, catalog lookups, model questions) sits in a dashed panel marked "Proposals, not decisions". The human decision has its own card, and the history is append-only. Nothing in the UI calls a candidate "confirmed" unless a reviewer recorded `confirmed`.
3. **409 is a normal path, not an error.** The draft stays in place, the case reloads so the other reviewer's change is visible, and saving again is a deliberate action. The journey test covers this with two accounts.
4. **Unavailable is distinct from empty, and empty from clean.** For example: "No dependency inventory published … unknown, not clean"; "No policy evaluation recorded … this is not an allow"; "Source not verified" in place of code. Missing backend routes render a dashed "Not available in this release" block that names the contract.
5. **State lives in the URL.** Inbox filters and selection, scan tabs, evidence filters, catalog kind/query/selection and scan pickers all survive reload, back and sharing. Bookmarks from the classic workspace (`/?run=&case=#observation-N`, `#studio`, `#delivery`) and prototype `?view=` links redirect to the new routes.
6. **Snapshot paging.** Inbox pages after the first pin `through_event`/`through_report` and say so ("frozen at event #N"), with a "Show latest" escape.
7. **Density over decoration.** Compact sharp tables, 13-14 px text, monospace for every ID, SHA and path, and no KPI cards except counts derived from data actually loaded on that page. The overview counts are live inbox totals, not synthetic metrics.
8. **Open concerns not solved here.**
   - The inbox needs one run read per distinct run on the page to show file and tool. This is bounded by page size but wasteful; see the inbox contract above.
   - Repository grouping is capped at 1,000 runs.
   - Assignment has no reviewer directory.
   - The source delivery supports light and dark themes.
   - Screen-reader testing so far is axe-core only, with no manual NVDA or VoiceOver pass yet.
