# Integration readiness

The reviewed release base preserves the RC and public containment
histories. Final integration uses a clean candidate branch and remains
in draft. Review the exact paths and dependencies again when the input
deliveries arrive.

## Hamza runtime

At inspection, b2edab5 on the R6 branch was a seed from the R5 course
delivery. No R7 delivery or reviewable shared-worker acceptance was
available. The seed publishes metadata from eight fixed public cases
over MCP stdio. The core is pinned at Python 3.12 with its own
dependencies. The standalone MCP environment uses a different Pydantic
and HTTP stack. Keep the service behind a process boundary or provide a
reviewed compatible lock. Avoid installing the standalone lock into the
core venv.

The standalone seed was inspected using MCP Inspector 2.19.0 with
Node 24.22.1 and a separate Python 3.12 venv. It listed three tools,
returned a valid case at the pinned public receipt digest and denied
an unadmitted case. This was an actual stdio tool call. It generated
no shared-runtime trace and made no hosted model calls.

For final acceptance, require the exact R6/R7 source, requirements
and runtime/Inspector receipt from Hamza. Compare the approved server
launch, allowed methods and artifact digest against the worker contract.
Verify one success and one out-of-scope denial. The shared trace should
record method/tool, request ID, admitted case, artifact digest, policy
decision and redacted outcome. Prove no access beyond the admitted
scope, no raw source leakage and no automatic security decision.
Keep provider selection unchanged.

## Frontend delivery

Require the returned source ZIP and provenance, reviewed frozen lockfile,
build/test commands and attribution from the developer. Preserve the
classic view as fallback. Compare changed files and API versions before
integration. The existing team branch is a reference seed.

| Contract | Existing test or exercise | Check with the delivered UI |
| --- | --- | --- |
| Identity and boundaries | Named workspace accounts, reviewer write guard, same-origin writes, repo scope concealment | Anonymous 401, viewer 403, unrelated case 404 and no token storage |
| Enrollment and job trace | Authored offline four-stage worker and duplicate job replay | Start an authorized job, refresh progress, verify trace and cancellation/recovery when supported |
| Evidence and findings | Verified Git source read, restricted source and missing evidence paths | Coverage unknown, unavailable 503 and restricted 403 stay distinguishable |
| Collaboration | Source-bound review cases, optimistic write versions, stale edits and idempotent intake | Retain draft on 409, show author/history, separate human actions from scanner output |
| Exports and integrations | Scoped export and explicit operator-only or unspecified tool status | Verify safe export and show disabled/incomplete tool states |
| Browser | Backend API fixtures and classic fallback | Actual integrated journeys at 1440/1024/390 including keyboard access, loading, empty, errors and deep links |

Run frozen-lockfile build, lint and tests after receipt. Exercise the
actual final browser and backend before marking F01–F05 accepted. Keep
the operator checklist and release notes current. Final C04 depends on
the delivery receipts, live fixture and private publication evidence,
team VPS acceptance for the required target, and actual owner
dispositions.

## Academic V1 contract

Classic workspace and scoped durable audits are the V1 interface.
The server admits a digest-bound snapshot from two retained public SARIF
files. The isolated Python 3.12 MCP child reads the pinned public receipt
and the trusted worker independently checks its output before checkpointing.
Analytics, hosted providers, private publication and other integrations
have their own prerequisites and receipts. R4 general guidance still needs
an admitted catalog/component binding. Premium frontend acceptance is V1.1.
