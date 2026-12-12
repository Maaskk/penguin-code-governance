# Missing backend requirements (frontend handoff)

Every operation below is consumed by the new frontend through `src/lib/contracts.ts`. Without a backend endpoint the UI renders an explicit "Not available from server" state and never fakes success. Fixture data exists only in `npm run dev:fixtures` (`src/preview/fixtures.ts`) and is labelled "Preview fixture" on screen.

Existing real endpoints (`/api/*` in `src/lib/api.ts`) are unchanged and still drive Overview, Repositories, Scans, Findings, Agent Studio, Reports and Policy.

| Operation id | Purpose | Input | Response | Permission |
|---|---|---|---|---|
| `enrollments.list` | List enrollments | authenticated scope, page, filter | opaque repo ID, display name, approved revision pairs, readiness, permissions | viewer (scoped) |
| `enrollments.request` | Request repository enrollment | approved SCM repository identity, request context | pending approval or scoped approved ID — never an arbitrary clone | reviewer; operator approval |
| `audit.preflight` | Get capabilities / preflight | repo ID, revision pair ID, profile, optional tool IDs, inference | versioned capability set, eligible tools + reasons, budget, expires_at, worker health | reviewer (scoped) |
| `audit.startFresh` | Start fresh audit | preflight ID, selection, consent, Idempotency-Key | new attempt/job ID or explicit duplicate, immutable scope, queued | reviewer (scoped) |
| `tools.status` | Tool status | tool ID, optional repo/job scope | version, configured, ready, eligible, last_check, reason, allowed_actions | viewer |
| `tools.operation` | Tool operation | allowed operation ID, approved scope/artifact ID, version, Idempotency-Key | operation ID/state, sanitized receipt, output links | reviewer; tool-specific |
| `tools.history` | Tool operation history | tool ID, cursor | operation rows: id, state, scope, started/finished, receipt digest | viewer |
| `connections.get` | External connection | operator-approved connection ID | base URL label, credential present (bool), last test, version | operator to change; viewer to read |
| `dojo.mapping` | DefectDojo product / engagement / test mapping | connection ID, repo ID | product type, product, engagements, tests with external IDs | viewer |
| `dojo.publish` | DefectDojo import / reimport | sealed report ID, mapped test ID, preview hash, version, confirmation | durable outbox op, target IDs, readback counts, confirmed|uncertain, close_old_findings=false | reviewer + publish grant |
| `dojo.findings` | DefectDojo findings readback | mapped test ID, page, filter | external finding ID, title, severity, active/verified/mitigated, internal case link | viewer |
| `dtrack.sync` | Dependency-Track BOM sync | approved SBOM digest, mapped project/version | upload token, async state, component readback, freshness | reviewer |
| `dtrack.projects` | Dependency-Track project readback | connection ID, repo ID | project UUID, version, last BOM import, component count, metrics source | viewer |
| `model.dispatch` | Hosted model dispatch | allowed provider/model IDs, evidence scope, budget consent | model receipt, token usage, outcome or abstention | reviewer + operator allowlist |
| `auth.login` | Session login / logout | username or email + password over TLS | HttpOnly SameSite cookie, account role/scope; 401 generic | anonymous (rate limited) |
| `auth.invite` | Invite acceptance / signup | invite token, name, password | verified | pending_approval | expired | used; role assigned server-side | anonymous with valid invite |
| `auth.recovery` | Password recovery | email (request) / token + new password (confirm) | generic accepted response; confirm returns success or expired | anonymous (rate limited) |
| `auth.sessions` | Session list / revoke | authenticated identity, session ID | sessions: id, created, last_seen, user agent label, current | self |
| `team.members` | Team members and invitations | page; invite: email + server-approved role/scope | members with role/scope; invitation status | operator |

## Integration steps for Codex
1. Implement an endpoint per row (paths are the backend's choice).
2. In `src/lib/contracts.ts`, replace `readContract/runContract` for that id with a real `api.ts` call.
3. Delete its entry from `src/preview/fixtures.ts`.
4. Run `node --test tests/*.test.mjs` and `npx tsc --noEmit`.

