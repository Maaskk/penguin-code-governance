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
