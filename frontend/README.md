# Investigation workspace

From the repository root with Node 22.12 or newer and pnpm installed, run:

```sh
pnpm --dir frontend install --frozen-lockfile
pnpm --dir frontend run build
```

Start the existing named-account FastAPI service after building. Open `/workspace/app/`. Its HTML, assets and API requests use the same authenticated origin. The bundle contains no fixture reports. For disposable database testing set `REVIEW_TEST_REACT=1` and run `python tests/workspace_browser.py` in the project environment after installing the root Playwright dependencies and Chromium. Set `CHROME_BIN` to use an installed Chrome. Set `REACT_SCREENSHOTS` to capture the three public-fixture viewport images.

The migration is opt-in. Set `REVIEW_REACT_WORKSPACE=1` to direct existing workspace entry links to React. Clear it to restore the prototype. `/workspace/classic` opens the prototype directly. The original report and both exports keep their routes. No SQLite migration is required.

| Product route under /workspace/app | Authenticated reads |
| --- | --- |
| / | Snapshot-paged investigation inbox |
| /repositories | Paginated /api/runs |
| /runs/:run | Run projection, hosted and deterministic receipt histories, pipeline attempts |
| /runs/:run/cases/:id | Investigation, original observations, exact source and human history |
| /activity | Cursor-paged team activity |

Mutation forms use the existing versioned decision, note, assignment, lifecycle, evidence-response and idempotent report APIs. Requests stay on the same origin. Changing location cancels obsolete reads. The browser keeps form state in memory.

## Verification and recovery

The verified toolchain used Node 24.22.3 and pnpm 11.25.0. Run `pnpm --dir frontend run lint` for strict TypeScript and format checks, `pnpm --dir frontend test` for bookmark translation, and `pnpm --dir frontend run build` before starting FastAPI. The source editor loads from a separate local chunk only for a verified citation. Its runtime styles require inline CSS; scripts, workers and requests stay on the application origin.

`/repositories` groups authorized reports by repository. `/scans?repo=...` filters scan history; `/settings` shows the effective authenticated account. Per-run Evidence, Research, Agent Studio, Compliance, Overview and Pipelines tabs preserve selection in the URL. Research reads only the configured archived public cohort with matching repository and revision. The same-origin server must start after the bundle exists. Set the feature flag on the service process when switching the default entry point.

To back up a pilot database, use SQLite's online backup API from an operator-controlled host. Open the source read-only, write to a new access-restricted backup file, then close both connections. To rehearse recovery, restore to a new disposable path using the same API, run `PRAGMA integrity_check`, and compare report counts, decision histories and access scopes before selecting the restored database. Database backups include account password verifiers and private evidence. The automated tests use temporary databases.

React, React DOM, React Router, Vite, Monaco and Prettier declare MIT licenses. TypeScript declares Apache-2.0 and axe-core declares MPL-2.0. Retain distribution notices, including Monaco third-party notices. The frontend lockfile pins the sanitizer and optional esbuild versions reviewed in the dependency audit.
