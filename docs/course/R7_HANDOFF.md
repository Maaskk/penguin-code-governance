# R7 backend integration handoff
R7 starts at R6 seed b2edab5bfd758595a4f1c9c720403524717b37cd and merges RC b89e2d847cca7181f041679e4857ccf789fe777a. Local R5 was clean. The frontend checkout had unrelated uncommitted design work, which was left in place. No completed local R6 branch was found in the inspected checkouts. R6's course files match the additive R5 delivery. R7 adds the worker consumer.

## Runtime contract
POST /api/workspace/{run}/audit-jobs accepts profile public_course_mcp or public_course_analytics, with inference offline. A named scoped reviewer is required. Existing same-origin write middleware applies. Admission rebuilds the exact public Semgrep/PMD report from its pinned retained artifacts and rejects any changed repo, revision, observation or restricted scope.

APPSEC_COURSE_PYTHON is an operator-supplied absolute path to an isolated MCP interpreter. The request cannot change it. The child runs benchmark.course_worker, receives no report bytes or repository paths, and reads only the pinned packaged public receipt. Its output is bounded to 64 KiB and 45 seconds. It runs MCP stdio and optionally the existing constrained Docker guest. The worker independently compares the eight cases, original priorities, unknown source/ASVS status, review requirement and aggregate totals before committing the stage. The trace records schema appsec.course-worker.v1, receipt and output digests, role, tool, duration and outcome.

The native four stages remain collect, correlate, investigate and report. The course result is stored in investigate.course and report.course. GET .../{job}/integrations also exposes course. For ordinary profiles its status is not_requested. Missing runtime or failed tool execution produces a failed job through the existing fixed error category. Job recovery, version checks, checkpoint integrity and cancellation use the existing queue. Completed stages are not rerun.

V1/V2 report checks consume the same pinned feedback receipt. Each version has 40 measured objective checks across eight cases and 16 unjudged qualitative checks. The baseline omits an applicability reason, giving eight objective failures. V2 explicitly abstains, giving zero. This measures preservation and documented uncertainty in a deterministic projection. Independent human labels, live vision and improved scanner accuracy remain unmeasured.

## Frontend routes at this base
| Method and path | Meaning |
|---|---|
| GET /api/runs?limit=50&offset=0 | Authorized runs, existing bounded paging |
| GET /api/report?run={run} | Original report with review data |
| GET /api/workspace/{run} | Investigation inbox and human history |
| POST /api/workspace/{run}/audit-jobs | Admit a durable job |
| GET /api/workspace/{run}/audit-jobs | Job history |
| GET /api/workspace/{run}/audit-jobs/{job} | State, completed stages and version |
| GET /api/workspace/{run}/audit-jobs/{job}/trace | Verified saved stage bodies |
| GET /api/workspace/{run}/audit-jobs/{job}/integrations | Scoped scanner, companion and course status |
| POST .../{job}/cancel?expected_version={version} | Versioned cancellation |
| POST .../{job}/recover?expected_version={version} | Recover an eligible failure or interruption |
| GET /api/catalog/sources | Catalog provenance |
| GET /api/catalog/{kind}?q={query}&limit=50&offset=0 | Catalog search |
| GET /api/agents/tools | Existing tool inventory |
| GET /api/runs/{run}/findings/{fid}/intelligence | Source-qualified lookup, applicability remains explicit |
| GET /api/runs/{run}/dependencies | Existing dependency inventory |
| POST /api/runs/{run}/findings/{fid}/decision | Existing versioned human decision |

Use the actual OpenAPI at the selected release revision for each existing DTO. New admission example is {"profile":"public_course_mcp","inference":"offline"}. Unknown profile or unsupported public report returns 422, viewer write 403, out-of-scope read 404, stale mutation or tampered checkpoint 409, queue exhaustion 429. The additive course projection has a schema field. Existing routes retain their current schemas and identifiers.

## Adoption and outstanding gates
| Work | Consumer and status | Next owner action |
|---|---|---|
| R1-R3 intelligence | Existing catalog and evidence APIs in RC | Preserve revision/source-qualified results in application |
| R4 modules | Four additive modules present in RC. Active audit_execution does not call them | Agree the admitted input/catalog binding before adding a general A3 invocation. No blanket applicability inference |
| R5 MCP/analytics | Explicit R7 worker profiles | Review exact controlled-fixture acceptance |
| R5 report evaluation | R7 isolated child and existing A4 report stage | Independent human assessment remains optional and unjudged |
| B01-B05/B07 | Historical RC/release manifest evidence | Release engineer validates combined candidate |
| B06 | New implementation and scoped tests | Team review and release acceptance required |
| B08 | Team deployment receipt dependency | Release engineer and owner run combined authorized VPS gate |
| I12 ScopeForge | Blocked. No exact URL, version, license or interface found in frozen roadmap/release manifest | Owner supplies contract or explicitly approves waiver. No waiver recorded |

Python 3.12 is the isolated MCP runtime tested here. Python 3.10 compatibility is pending. Packaging changes belong to PR #17's release engineer. Install the MCP environment separately using the R5 dependency lock adapted to the target platform, keep FastAPI's pinned server dependencies intact, configure APPSEC_COURSE_PYTHON, and include the packaged public receipt and source modules in any candidate payload. No competing Dockerfile is supplied.

## Reproduction
From a trusted checkout on Linux, with a private disposable SQLite database and existing server dependencies, set PYTHONPATH to include the root, tests, deploy and app directories, then set APPSEC_COURSE_PYTHON. Run python3 tests/r7_run.py. The test admits the original public scanner report on disposable authenticated state, invokes the durable worker, reads the same trace after a second drain, verifies repository isolation and viewer denial, and rejects a changed checkpoint. The Docker profile needs the existing image pinned in app/course_analytics/sandbox.py. No pull or build is permitted by that runner.

Tests run on the local WSL Linux worker with the isolated MCP venv on D:. WSL lacked pip/ensurepip, so exact Linux binary wheels were installed from the existing Windows pip into the isolated Linux environment. The SDK remains outside the server dependency path. A local executable wrapper delegates Docker CLI to the existing Windows Docker engine without enabling machine-wide WSL Docker integration.

## Exact local acceptance
Tested commit 58c20f93aac1dc5c6c061446c5cecf5b7dab2aa4. Worker suite 9 tests in 24.694 s, historical queue suite 4 in 2.530 s, R5 course suites 49 in 37.113 s. All passed, zero errors or skips. There were 62 executions covering 58 distinct tests because the four queue regressions also run in the worker subclass. Public metadata and private log hashes are in r7-acceptance.json. Whole-repo discovery, CI, Python 3.10 and team deployment remain unverified.
