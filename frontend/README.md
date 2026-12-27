# Security workspace (React)

An evidence-first review workbench for the FastAPI service in `deploy/`. It reads scans, scanner observations, verified source citations, audit-job traces, catalog intelligence and dependency inventories, and records human decisions through the existing versioned review APIs. It ships as a static same-origin bundle under `/workspace/app/`. The classic interface at `/workspace` stays available as a fallback.

The bundle contains no fixture data, credentials or API origin. Requests stay on the same origin. The deployed session uses a secure HTTP-only cookie. Local fixtures also support HTTP Basic. Only display preferences (density, source wrapping, reduced motion) are stored locally.

## Toolchain

- Node 22.13 or newer (integrated build uses Node 24.12.0)
- pnpm 11.25.0. If it is not installed, run every `pnpm` command below as `npx -y pnpm@11.25.0 …`.

```sh
pnpm --dir frontend install --frozen-lockfile
pnpm --dir frontend run lint        # strict TypeScript + Prettier check
pnpm --dir frontend test            # node --test unit tests (lib/, links)
pnpm --dir frontend run build       # writes deploy/frontend-dist (git-ignored)
python deploy/frontend_bundle.py deploy/frontend-dist   # seal with API dependencies installed
pnpm --dir frontend run dev         # Vite on :5173, proxies /api and exports to WORKSPACE_BACKEND
```

`WORKSPACE_BACKEND` defaults to `http://127.0.0.1:8765`, which is the disposable backend below. The proxy only exists in development.

## Disposable local backend

`frontend/scripts/dev_backend.py` runs the unmodified RC FastAPI app against a fresh temporary SQLite database. It is seeded only with public or synthetic fixtures:

- the archived public OWASP Benchmark report in `docs/research/r0`, with no checkout, so source is truthfully unavailable;
- a synthetic `example/payments-service` Git repository: three scanners, bandit partial coverage, an older revision, a separate restricted gitleaks report and an SBOM;
- the synthetic catalog fixture from the unit tests, review history, pipeline receipts, and one audit job drained by the real worker.

It uses the same authenticated asset route as the API to serve the sealed bundle. Set up a Python 3.12 virtual environment:

```sh
python3.12 -m venv .venv-frontend
.venv-frontend/bin/pip install fastapi==0.115.12 uvicorn==0.34.3 pydantic==2.11.10 \
  packaging==25.0 semantic-version==2.10.0 packageurl-python==0.17.6
.venv-frontend/bin/python frontend/scripts/dev_backend.py --port 8765 [--state EMPTY_DIR]
```

Run this worker-backed fixture under Linux or WSL with Linux Python. Native Windows Python lacks the POSIX file lock used by the worker. The Academic V1 frontend fixture acceptance workflow runs the same journey on Ubuntu.

It prints the state directory. `<state>/credentials.json` (mode 0600) holds one generated test password for these accounts: `dev-reviewer`, `dev-lead` and `dev-publisher` (reviewers; `dev-publisher` is the engine publisher), `dev-viewer` (read-only), `dev-scoped` (viewer limited to `example/payments-service`) and `dev-empty` (viewer with an empty scope). Set `DEV_WORKSPACE_PASSWORD` to choose the password. Never point the script at a production database, real reports or a hosted model.

## Browser acceptance journey

From the repository root:

```sh
pnpm install --frozen-lockfile                      # root Playwright 1.62.1
WORKSPACE_STATE=<state dir> \
CHROME_BIN=<optional Chromium/Chrome binary> \
SCREENSHOTS=docs/frontend/screenshots \
node frontend/tests/browser/journey.mjs
```

The journey checks:

- keyboard navigation, URL-backed filters and route reloads;
- verified, unavailable (503) and restricted (403) source;
- 409 conflict draft retention, 422 messages, and 401, 503 and timeout states;
- reviewer, viewer, scoped and empty accounts, and job cancellation;
- exports, catalog, SBOM, integrations and policy;
- axe-core at 1440, 1024 and 390 px, with no horizontal page scroll.

Set `CHROME_BIN` when Playwright's pinned Chromium is not installed.

## Serving

Academic V1 serves `/workspace/app/` for named accounts when the immutable bundle and its digest are configured. See `docs/release/INSTALL.md` for packaging and rollback. The original report, classic workspace and both exports keep their routes.

## Backup and recovery

To back up a pilot database, use SQLite's online backup API from an operator-controlled host. Open the source read-only, write to a new access-restricted backup file, then close both connections. To rehearse recovery, restore to a new disposable path using the same API, then run `PRAGMA integrity_check`. Compare report counts, decision histories and access scopes before you select the restored database. Database backups include account password verifiers and private evidence. The automated tests use temporary databases.

## Licenses

React, React DOM, React Router, Vite and Prettier declare MIT licenses. TypeScript declares Apache-2.0 and axe-core declares MPL-2.0. Retain distribution notices. The frontend lockfile pins the sanitizer and optional esbuild versions reviewed in the dependency audit. Monaco is no longer a dependency: verified citations are at most a few lines and render in a native, accessible code view.


## Design

Light theme by default (deep-indigo navigation, white cards, violet accent) with a dark theme toggle in the top bar and Settings; the choice is a per-browser display preference. Fonts are IBM Plex Sans and IBM Plex Mono, bundled locally from `@fontsource` (SIL Open Font License 1.1), so no font request leaves the origin. Source excerpts are syntax-colored by a small local tokenizer (`src/lib/highlight.ts`) that never changes the cited bytes.

For a live preview with hot reload, start the disposable backend, then run Vite with `WORKSPACE_STATE=<state dir>`: the dev proxy signs in as `dev-reviewer` (override with `WORKSPACE_DEV_USER`) so no password prompt appears. This applies to `vite` dev only, never to the build.
