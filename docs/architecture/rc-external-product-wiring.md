# RC external interoperability and job status

I05 accepted in CI run 48642297532: SpotBugs 4.9.3, FindSecBugs 1.14.0,
Java 17, expected WEAK_MESSAGE_DIGEST_MD5. I09/I10 passed again in that
run. Scoped fixture acceptance is not automatic repository-wide scanning.

I01: existing DefectDojo build_plan, scope_check, durable send_once and
reconcile now accept the exact original RC synthetic worker receipt
639f785505fcff3c0c40de414dd7af1a75e3e7944537240a8c566b932de9e914 in
addition to the older accepted pilot. Reconstruct only the three original
SAST projections from verified bundle and independently match the
admitted SQLite report and source/receipt identity. No private source,
dependency, or secret exports. No automatic network action. Existing
dojo_pilot CLI can dry-run against rc-batch.7xX04mQn/full-worker; all
old outbox contracts remain valid. Actual dry-run on the retained RC
and real disposable lifecycle are required before I01 product acceptance.

GET /api/workspace/{run}/audit-jobs/{job}/integrations gives authorized
read-only per-job scanner and companion status, counts and policy outcome
from the durable checkpoint. Separate operator fixture profiles are not
misrepresented as automatic job integrations. No frontend change.
