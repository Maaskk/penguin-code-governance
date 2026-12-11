# Frontend handoff — security workspace R1

This file records the original frontend delivery against its older RC. For the integrated Academic V1 contract and operating instructions, see [the frontend README](../../frontend/README.md) and [the release install guide](../release/INSTALL.md).

| | |
| --- | --- |
| Branch | `team/frontend-r1` |
| Base | `2297de2ed2e1627f53aa3b2f5929e53fdb025e25`: RC `4dfe9e3` plus the 27 seeded React/design files from `ossama/r1-design-review@de018c9` |
| Head | Tip of local `team/frontend-r1` (unpushed); see `git log 2297de2..HEAD` |
| Draft PR target | `ossama/rc-backend-recovery`. Do not merge or deploy. |
| Scope touched | `frontend/`, `docs/frontend/`, one `.gitignore` line (`deploy/frontend-dist/`) |
| Not touched | Agents, scanner policies, the database trust model, `deploy/*.py`, the release workflow, credentials, real reports |

The product critique lives in `docs/frontend/PRODUCT_REVIEW.md`. This file covers what was built, how it maps to the API, how to verify it, and what is still needed from the backend.

## What changed

- **Rebuilt the React workspace.** It has grouped navigation (Work / Analysis / Governance), a context bar (repository · revision · run · account), a navigation-only command palette (`⌘K`), and 20 routes covering the 21 logical screens.
- **Added a typed API layer** (`src/lib/api.ts`, `src/lib/types.ts`) with:
  - same-origin requests and a 20 s timeout;
  - aborting obsolete reads, so a stale response never overwrites newer state;
  - explicit 401/403/404/409/422/429/503/timeout language (`src/lib/errors.ts`);
  - in-memory drafts that survive 409 conflicts.
- **Built the flagship investigation room** with three panes:
  - left: the observations rail;
  - centre: verified source with the reported line, the immutable scanner claim, machine context labelled "Proposals, not decisions", and an append-only history;
  - right: the reviewer inspector, with decision, owner, lifecycle, notes and evidence responses;
  - tablet puts the inspector below; mobile stacks everything.
- **Fixed defects in the seeded prototype.** It called routes the RC does not serve: `/api/workspace/repositories/all`, `/api/workspace/context/me` and `/api/workspace/{run}/research`. It also passed a `repo` filter that `/api/runs` ignores, so "scans for repo X" listed every repository. It passed an inbox `priority` filter the backend ignores, and linked to `/workspace/classic`, which does not exist. Each is now either served from a real route or shown as an explicit pending contract.
- **Removed Monaco.** The source endpoint returns at most `line-3..line`, and a native `<pre>` view is accessible, themable and avoids a multi-megabyte chunk plus worker/CSP requirements.
- **Added a disposable backend** (`frontend/scripts/dev_backend.py`). It runs the unmodified RC app on synthetic/public fixtures, plus a browser acceptance journey (`frontend/tests/browser/journey.mjs`) and unit tests (`frontend/tests/*.test.mjs`).

## Route map

All routes sit under `/workspace/app`. "Paged runs" means `GET /api/runs?limit=100&offset=…`, at most 10 pages, with a visible notice if truncated.

| Route | Page | Endpoints (exact) | States handled |
| --- | --- | --- | --- |
| `/` | Overview (`Home.tsx`). Classic bookmarks `/?run=…&case=…#…` redirect first. | `GET /api/workspace/inbox/all?limit=1&owner=me` and `…&status=open\|investigating\|awaiting_evidence\|reviewed` (totals only); `GET /api/workspace/activity/all?limit=8`; paged runs; identity from `GET /api/workspace/{first run}` | Loading, per-tile error with HTTP code, empty activity, empty scope |
| `/inbox` | Inbox (`Inbox.tsx`) | `GET /api/workspace/inbox/all?q&status&owner&offset&through_event&through_report&limit=25`; `GET /api/workspace/{run}` once per distinct run on the page (immutable file/line/tools and preview only) | Snapshot-frozen paging, URL filters and selection, keyboard `j/k/↑/↓/Enter/o`, empty, filtered-empty, error, refresh-in-place |
| `/repositories` | Repositories | Paged runs, grouped client-side by owner | Truncation notice, empty scope, search-empty |
| `/repositories/:owner/:name` | Repository detail | Paged runs; `GET /api/workspace/pr-reviews/list?repo=…&limit=25` | Unknown or out-of-scope repository, no PR admissions |
| `/scans` | Scan history | Paged runs (client repository/text filter) | Truncation, empty, filter-empty |
| `/runs/:run` | Scan, tab `?tab=overview\|findings\|evidence\|coverage\|jobs\|agents\|pipelines\|dependencies\|compliance\|submit`. Legacy `?view=` redirects. | `GET /api/workspace/{run}`; `GET /api/workspace/{run}/pipelines`; `GET/POST /api/workspace/{run}/audit-jobs`; agent receipts (see `/agents`); `GET /api/runs/{run}/dependencies?kind&q&limit=50&offset`; `POST /api/workspace/{run}/reports` with `Idempotency-Key`; links `/report.md?run=`, `/report.sarif?run=`, `/?run=` | 404 (concealed), partial-coverage banner, missing receipts, restricted gitleaks report (no job launch), reviewer-only tabs |
| `/runs/:run/cases/:id` | Investigation room | `GET /api/workspace/{run}`; `GET /api/workspace/{run}/{fid}/source/{index}`; on demand `GET /api/runs/{run}/findings/{fid}/intelligence`; `POST /api/runs/{run}/findings/{fid}/decision`; `POST /api/workspace/{run}/{fid}/assignment\|status\|notes\|evidence-response` (all with `expected_version`); reviewer-only `POST /api/runs/{run}/findings/{fid}/assist` (hidden for gitleaks) | Verified source (line highlight, blob/SHA/citation); 503 "Source not verified"; 403 "Source restricted"; 409 with draft kept and the server version shown; 422 verbatim; viewer read-only; manual report without evidence; "Reviewed" disabled until a decision exists |
| `/runs/:run/jobs/:job` | Audit job | `GET /api/workspace/{run}/audit-jobs/{job}`, `…/trace`, `…/integrations`; `POST …/{job}/cancel\|recover?expected_version=N` (reviewer); `GET /api/workspace/{run}` | Four stages in recorded order; durations only when `duration_ms` was measured; 409 integrity failure withholds the trace; operator-reconciliation issues; no control in terminal states |
| `/activity` | Activity | `GET /api/workspace/activity/all?limit=30&before=seq` | Cursor paging, empty |
| `/pull-requests` | PR reviews | `GET /api/workspace/pr-reviews/list?limit=25&offset` | "Historical, not live" banner, empty |
| `/pull-requests/:ident` | PR dossier | `GET /api/workspace/pr-reviews/{ident}`; `GET …/{ident}/currentness?limit=25` | 404, no currentness checks; remote attestation is always shown as no |
| `/agents` | Agent Studio | `GET /api/agents/tools`; for `?run=`: `GET /api/workspace/{run}/audit-jobs` and the latest job's `/trace`, `GET …/executions?history=true`, `GET …/hosted-claims?limit=25`, `GET …/delegations?limit=25`, `GET …/product-reviews?limit=10` | Inventory explicitly not execution evidence; empty receipts; R5/R6 pending blocks |
| `/intelligence` | Catalog browser | `GET /api/catalog/sources`; `GET /api/catalog/{kind}?q&limit=25&offset`; `GET /api/catalog/{osv\|attack_patterns\|certfr}/{id}/related?limit=10` | 503 "Catalog unavailable", `not_in_snapshot`, `relation_index_unavailable`, applicability "not assessed" |
| `/dependencies` | Dependencies (`?run=`) | `GET /api/runs/{run}/dependencies?kind=components\|vulnerabilities\|candidate_links&q&limit=50&offset` | `not_published` shown as "unknown, not clean", artifact status and digests, CVSS by source |
| `/research` | Research lab | None | Pending: backend contract |
| `/reports` | Reports & ASVS (`?run=`) | `GET /api/workspace/{run}`; export links | Human decisions table only; machine assessments kept separate |
| `/integrations` | Integrations (`?run=`) | `GET /api/workspace/{run}/audit-jobs`; latest job `…/integrations` | No job, 409 integrity, `operator_profile_only`, `not_requested`, `interface_unspecified` (ScopeForge) |
| `/policy` | Release & policy (`?run=`) | Same as integrations, plus `GET /api/workspace/{run}` | No evaluation is never an allow; production approval always shown as recorded (no); release record pending |
| `/settings` | Settings | Paged runs; identity from `GET /api/workspace/{first run}` | Account not confirmed when scope is empty; display preferences only in `localStorage` |
| `*` | Not found | None | Link to the inbox |

## 21-screen checklist

| # | Screen | Route | Status |
| --- | --- | --- | --- |
| 1 | Workspace home | `/` | Implemented |
| 2 | Repository list | `/repositories` | Implemented with pending contract (server-side repository index) |
| 3 | Repository detail | `/repositories/:owner/:name` | Implemented |
| 4 | Scan history | `/scans`, `/runs/:run?tab=coverage` | Implemented with pending contract (repository filter, totals, per-run coverage in list) |
| 5 | Scan/job launch | `/runs/:run?tab=jobs` | Implemented. Offline by default; hosted needs explicit consent and is never offered for enrolled profiles. |
| 6 | Job detail | `/runs/:run/jobs/:job` | Implemented |
| 7 | Findings inbox | `/inbox` | Implemented with pending contract (priority filter, sort, immutable fields in rows) |
| 8 | Investigation room | `/runs/:run/cases/:id` | Implemented |
| 9 | Evidence/artifact explorer | `/runs/:run?tab=evidence` | Implemented |
| 10 | Review/collaboration | Room inspector and history | Implemented with pending contract (reviewer directory for assignment) |
| 11 | Agent Studio | `/agents`, `/runs/:run?tab=agents` | Implemented |
| 12 | Agent tool/provider inventory | `/agents` | Implemented. R5/R6 receipts: Pending, backend contract. |
| 13 | Pipeline/PR history | `/runs/:run?tab=pipelines`, `/pull-requests` | Implemented |
| 14 | Intelligence browser | `/intelligence`, room "Look up catalog entries" | Implemented |
| 15 | Dependency/SBOM | `/dependencies`, `/runs/:run?tab=dependencies` | Implemented |
| 16 | Integration center | `/integrations` | Implemented (per job only) |
| 17 | Policy/release/provenance | `/policy` | Implemented with pending contract (`release-evaluation.v1`) |
| 18 | Compliance/ASVS | `/reports`, `/runs/:run?tab=compliance` | Implemented |
| 19 | Report/export | `/reports`, scan header | Implemented |
| 20 | Research lab | `/research` | Pending: backend contract |
| 21 | Team activity/settings | `/activity`, `/settings` | Implemented with pending contract (identity and scope endpoint) |

## Unresolved API contracts

Proposals only. They need owner review (Ossama / Hamza) before anyone implements them. Every one is read-only or reuses an existing versioned write.

1. **Identity.** `GET /api/workspace/context/me` → `{"user": str, "role": "viewer"|"reviewer", "repos": [str] | null}`. Today the identity comes from the first authorized run's workspace, so an empty scope cannot confirm the account.
2. **Reviewer directory.** `GET /api/workspace/reviewers?repo=owner/name` → `[{"name": str}]`. These are reviewers who may own a case in that repository, matching the server-side check in `save_event`. Today the picker suggests accounts seen in history and the server returns 422 for invalid owners.
3. **Repository index.** `GET /api/workspace/repositories?q&limit&offset` → `{"items": [{"repo", "runs", "revisions", "latest_run", "latest_commit"}], "total"}`. Today grouping is client-side over at most 1,000 runs.
4. **`/api/runs`.**
   - Add `repo` and `q` filters, `total`, the `published` sequence, and `tools` (`{tool: complete|incomplete}`).
   - Rename or alias `findings` to `cases`: it counts review groups, not observations.
5. **Inbox.**
   - Add a `priority` filter, `sort=priority|recent`, and `owner=none` for unassigned.
   - Return immutable `file`, `line`, `origin`, `tools[]` and `decision: {status, priority}|null`, so the inbox does not fetch whole run workspaces.
6. **Single case.** `GET /api/workspace/{run}/{fid}` → one item from `cases()`, so the room does not load every investigation of a large run.
7. **Research.** `GET /api/research/cohorts` → `{"revision", "sha256", "scope": "public_owasp_benchmark", "cohorts": {name: {method: {"n","tp","tn","fp","fn"}}}}`. Archived public artifact only; never a live run.
8. **Release evaluation.** `GET /api/workspace/{run}/release-evaluations` → `[{"schema":"release-evaluation.v1","repository","revision","artifact_sha256","environment","policy_version","mode":"advisory"|"enforced","outcome","evidence_ids":[]}]`, as proposed in `docs/architecture/frontend-contracts-r1.md`.
9. **R6 runtime receipts.** `GET /api/workspace/{run}/runtime-receipts?limit&offset` → typed, digest-identified receipts, read-only. The UI has a pending slot for these.
10. **Global job queue.** `GET /api/workspace/audit-jobs?status&limit&offset` → jobs across authorized runs, for a queue view. Today jobs are only visible per run.
11. **Timestamps.** `recorded_at` from SQLite `CURRENT_TIMESTAMP` has no zone (UTC is assumed in `parseTime`). Proposal: ISO-8601 with an offset everywhere.
12. **Assist.** Confirm whether `POST /api/runs/{run}/findings/{fid}/assist` should be exposed. It calls `MODEL_ENDPOINT`, a local model in the compose stack. The UI shows it to reviewers only, never for secret candidates, and reports 503 honestly.
13. **Not implemented by design until contracts exist:** policy exceptions, threat models, remediation verification, and external writes (DefectDojo / Dependency-Track delivery).

## Proposed serving integration (not committed)

`deploy/server.py` at the RC does not serve the bundle. Here is a narrowly scoped, opt-in patch. It reuses the existing auth, TrustedHost and cross-origin middleware because it is a normal app route.

```python
# deploy/server.py — append after the existing routes
from fastapi.responses import FileResponse, RedirectResponse

FRONTEND = Path(__file__).with_name("frontend-dist")  # deploy/frontend-dist locally, ./frontend-dist in the image

if os.getenv("REVIEW_REACT_WORKSPACE") == "1":
    @app.get("/workspace/app", include_in_schema=False)
    def react_root():
        return RedirectResponse("/workspace/app/")

    @app.get("/workspace/app/{path:path}", include_in_schema=False)
    def react_app(path: str):
        index = FRONTEND / "index.html"
        if not index.is_file():
            raise HTTPException(503, "Workspace bundle not installed")
        root = FRONTEND.resolve()
        target = (FRONTEND / path).resolve()
        if path and target.is_file() and root in target.parents:
            return FileResponse(target)
        return FileResponse(index)  # SPA fallback for deep links
```

Dockerfile (build stage; `deploy/frontend-dist` stays git-ignored):

```dockerfile
FROM node:22.12-alpine AS frontend
WORKDIR /src
RUN npm install -g pnpm@11.25.0
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml frontend/
RUN pnpm --dir frontend install --frozen-lockfile
COPY frontend frontend
RUN pnpm --dir frontend run build          # writes /src/deploy/frontend-dist
# … existing python stage …
COPY --from=frontend /src/deploy/frontend-dist ./frontend-dist
```

- The classic interface stays at `/workspace`, and `/`, `/report.md` and `/report.sarif` are unchanged.
- The middleware already sets `Cache-Control: private, no-store` and `nosniff`.
- Suggested CSP for the bundle routes: `default-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'`. The bundle uses inline `style` attributes for bar widths and has a `data:` favicon.
- Linking the classic page to React, if wanted, is a separate one-line change in `deploy/workspace.html` behind the same flag.

`frontend/scripts/dev_backend.py` mounts exactly this logic in-process for local testing, without modifying `server.py`.

## Migration and rollback

1. Build: `pnpm --dir frontend install --frozen-lockfile && pnpm --dir frontend run build`.
2. Apply the serving patch and Dockerfile stage after review, then set `REVIEW_REACT_WORKSPACE=1` on the service process. No SQLite migration is required. Reads and writes use existing routes and the existing optimistic `expected_version` contract.
3. Run the browser journey against a fresh disposable database, then against the isolated VPS acceptance environment.
4. **Rollback:** unset `REVIEW_REACT_WORKSPACE`, or remove `frontend-dist` from the image. `/workspace/app/*` then returns 404 and reviewers use `/workspace`. Nothing in the database depends on the React client, because events written through it are identical to classic writes.

## Design decisions

- **Machine and human are never merged.**
  - Scanner priority is labelled "scanner".
  - Engineer reports are labelled "proposed".
  - Human decisions appear only in the decision card, the history and the reports table.
  - ASVS assessments and catalog lookups sit in a dashed "Machine context — Proposals, not decisions" panel.
- **Green means verified bytes only.** `statusTone` never returns the verified tone. "Complete", "success" and "allow" are recorded states, shown neutral. Only the source citation badge ("Bytes verified at this revision") is green, and it states that verification does not prove the claim.
- **No invented numbers.** Counts are server totals or client counts of data actually loaded. Durations appear only when `duration_ms` was measured. Lists that are client-grouped say so, and say when they are truncated.
- **Absence is not cleanliness.** A missing SBOM, missing policy evaluation, unavailable source or incomplete scanner is shown as unknown, with the server's reason.
- **404 concealment.** The UI never distinguishes "missing" from "outside your scope", matching the server.
- **URL is the state.** Filters, selection, tabs, the chosen run and the inbox snapshot (`through_event`/`through_report`) are in the URL, so reloads, back and bookmarks work. Classic and prototype bookmarks are translated (`src/links.ts`).
- **Visual system.**
  - The agreed charcoal palette, a system font stack, 13–14 px text with 12 px metadata and 22–26 px headings, and a 4/8/12/16/24 spacing scale.
  - Sharp compact tables with a density preference.
  - Severity always has a shape and text as well as colour.
  - No gradients, glows, marketing cards or logos. The mark is a typographic `§`.
  - The product is not branded "Penguin"; it is "Security workspace" pending a name decision.

## Known limitations

- Repository and scan grouping is client-side over at most 1,000 runs (contract 3/4).
- Inbox rows and the room fetch whole run workspaces (contracts 5/6). This is fine for the fixtures and slow for very large runs.
- The UI is dark only. There is no light theme or high-contrast theme beyond WCAG AA contrast of the palette.
- Agent names are shown as recorded (French) next to English role labels (A1 Launch, A2 Correlate, A3 Investigate, A4 Report).
- HTTP Basic has no sign-out. Users close the browser session.
- The journey captures screenshots but does not diff them. Playwright `toHaveScreenshot` baselines are a follow-up once the visual design is approved.
- The hosted inference option is offered with explicit consent whenever the backend accepts it. Whether a provider is configured is only visible after the job runs (`readiness`).

## Commands

```sh
npx -y pnpm@11.25.0 --dir frontend install --frozen-lockfile
npx -y pnpm@11.25.0 --dir frontend run lint
npx -y pnpm@11.25.0 --dir frontend test
npx -y pnpm@11.25.0 --dir frontend run build
python3.12 -m venv .venv-frontend
.venv-frontend/bin/pip install fastapi==0.115.12 uvicorn==0.34.3 pydantic==2.11.10 packaging==25.0 semantic-version==2.10.0 packageurl-python==0.17.6
.venv-frontend/bin/python frontend/scripts/dev_backend.py --port 8765
npx -y pnpm@11.25.0 install --frozen-lockfile
WORKSPACE_STATE=<state dir> SCREENSHOTS=docs/frontend/screenshots [CHROME_BIN=…] node frontend/tests/browser/journey.mjs
```

## Verification

Run on 2026-12-11, macOS arm64, Node 24.21.0, pnpm 11.25.0, Python 3.12 venv, Chromium 1254 (Chrome for Testing), against `frontend/scripts/dev_backend.py` on a fresh temporary state directory.

| Check | Result |
| --- | --- |
| Baseline at 2297de2 | lint failed (Prettier, 4 files); `node --test` 2/2; build ok |
| `pnpm --dir frontend run lint` (tsc strict + Prettier) | pass |
| `pnpm --dir frontend test` | 26/26 pass (links 5, format 10, errors 5, query 6) |
| `pnpm --dir frontend run build` | pass; JS 386.0 kB (115.8 kB gzip), CSS 26.8 kB (6.2 kB gzip); no Monaco chunk |
| `node frontend/tests/browser/journey.mjs` | 29/29 steps pass |
| axe-core on 14 pages (1440 px) | 0 serious or critical violations; 0 moderate after fixes |

The journey covers: live queue totals; inbox keyboard selection (j/k, Enter) and URL-backed filters across reload; verified source with the reported line; source unavailable (503) and secret-restricted (403) variants; 409 conflict with draft retention and successful resave; human decision recorded separately from scanner evidence; server 422 shown verbatim; coverage, evidence, pipeline tabs; classic and prototype bookmark redirects; four recorded audit stages; reviewer job cancellation with expected version; Agent Studio, intelligence, dependencies (published and not published), integrations, policy, reports and Markdown/SARIF export routes; concealed 404; mocked 401, 503 and timeout states; viewer read-only (UI and API 403); repository scope isolation; empty-scope states; unauthenticated 401; no horizontal scroll at 1024 px and 390 px, off-canvas navigation at 390 px.

Not covered here: the real deployed service and TLS/SSH tunnel, hosted inference (never called), DefectDojo/Dependency-Track live delivery (not offered by the UI), PR dossier admission (no fixture; empty state only), and `tests/workspace_browser.py`, which still targets the classic `/workspace` page.

### Screenshots

Public and synthetic fixtures only, captured from the real backend by the journey:

Captured by the journey from synthetic/public fixtures only (`docs/frontend/screenshots/`):

- [02-inbox.jpg](screenshots/02-inbox.jpg)
- [03-room-verified-source.jpg](screenshots/03-room-verified-source.jpg)
- [04-room-source-unavailable.jpg](screenshots/04-room-source-unavailable.jpg)
- [05-room-restricted.jpg](screenshots/05-room-restricted.jpg)
- [06-room-409-conflict.jpg](screenshots/06-room-409-conflict.jpg)
- [07-scan-overview.jpg](screenshots/07-scan-overview.jpg)
- [08-evidence-explorer.jpg](screenshots/08-evidence-explorer.jpg)
- [09-coverage.jpg](screenshots/09-coverage.jpg)
- [10-audit-job-trace.jpg](screenshots/10-audit-job-trace.jpg)
- [11-agent-studio.jpg](screenshots/11-agent-studio.jpg)
- [12-intelligence.jpg](screenshots/12-intelligence.jpg)
- [13-dependencies.jpg](screenshots/13-dependencies.jpg)
- [14-integrations.jpg](screenshots/14-integrations.jpg)
- [15-release-policy.jpg](screenshots/15-release-policy.jpg)
- [16-reports-asvs.jpg](screenshots/16-reports-asvs.jpg)
- [17-repositories.jpg](screenshots/17-repositories.jpg)
- [18-scans.jpg](screenshots/18-scans.jpg)
- [19-activity.jpg](screenshots/19-activity.jpg)
- [20-pull-requests.jpg](screenshots/20-pull-requests.jpg)
- [21-research.jpg](screenshots/21-research.jpg)
- [22-settings.jpg](screenshots/22-settings.jpg)
- [23-viewer-read-only.jpg](screenshots/23-viewer-read-only.jpg)
- [24-empty-scope.jpg](screenshots/24-empty-scope.jpg)
- [25-room-1024.jpg](screenshots/25-room-1024.jpg)
- [25-room-390.jpg](screenshots/25-room-390.jpg)
- [26-inbox-1024.jpg](screenshots/26-inbox-1024.jpg)
- [26-inbox-390.jpg](screenshots/26-inbox-390.jpg)
- [27-navigation-390.jpg](screenshots/27-navigation-390.jpg)
