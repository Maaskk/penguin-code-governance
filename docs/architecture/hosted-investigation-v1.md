# Hosted investigation planner v1

The accepted deterministic R3 worker, workspace and assessment policy remain
unchanged. The new standalone experiment selects tool groups from the accepted
cross-revision follow-up plan. Two A4 decision rounds, up to three A3 tasks per
round, second round receives coarse first-round outcomes and excludes the
previous tool. A4 replays local evidence verification. Completed SQLite stages
are not reexecuted and uncertain reserved calls are never retried.

Default offline policy makes no network calls. Optional hosted mode uses the
existing configured Groq model and requires explicit CLI authorization,
APPSEC_HOSTED_OPT_IN=yes, APPSEC_PUBLIC_BENCHMARK_CONSENT=yes,
APPSEC_GROQ_FREE_CONFIRMED=yes and a valid locally supplied GROQ_API_KEY.
Only anonymous task labels, fixed tool identifiers, bounded task counts and
coarse projection status counts enter the provider prompt. No report, source,
package, advisory, revision, case ID or receipt hash is transmitted. The API
key is used only as authentication. Two requests maximum, 50 completion tokens
per request, no retry/fallback. Account free-tier controls are operator
attestation, not a guarantee of zero provider charges. A model can stop.
No live request is needed to validate the local offline path. This is not
production admission, private-source hosted processing, or proof of improved
detection accuracy.

Provider diagnostics: acceptance summaries expose sanitized decision statuses,
HTTP status, fixed diagnostic categories and reported usage if validated. No
raw provider message or credential is retained. A rejected HTTP 200 response
is distinguished from transport failure when possible. Existing failed runs
can be inspected through their private planner.json, without retrying.

## Operator TLS settings
The hosted acceptance CLI preserves SSL_CERT_FILE and SSL_CERT_DIR from the
trusted operator environment only for the scoped provider call. The scanner,
unit-test subprocesses and local workflow remain isolated. No proxy variables
or unrelated credentials are restored. Standard HTTPS certificate and hostname
verification remains enabled; this does not bypass TLS validation. A prior
attempt lacking HTTP status does not prove a certificate failure.

## Pending-evidence planner v2
The earlier accepted HTTP 200 response selected stop (157 provider-reported
 tokens). This verified transport and parsing, not tool execution. The new
anonymous menu includes bounded pending task counts and explains why each
source check is offered. Normal mode still allows stop. Explicit
--require-initial-selection is a constrained benchmark, not an autonomy or
quality claim: first round must choose an offered label; second round may
stop. An invalid action is rejected, not substituted. New durable contracts
bind this policy; do not resume old planner databases under the new policy.
Acceptance distinguishes abstention, partial execution and provider failure.
No extra network calls or retries are introduced.
