# RC checkpoint — 2026-12-10

I01 accepted for the exact synthetic worker at 2ce3593. Operator ran
app.dojo_live_acceptance --rc-worker-lifecycle and the independent
benchmark.dojo_receipt_audit with the same profile. Both succeeded.
Three initial imports (7/8/9) and three reimports (10/11/12) bound to
tests 4/5/6. Six reservations, three exact finding sets preserved,
zero replay writes, zero automatic closure/reactivation, zero private
repository exports. Audit did not repeat authenticated live reads.
Original receipt SHA-256 993bf22ae4da1ee66ab1014b7bb1fca8a17fac5d1edad7fde471c24951484fbc.
RC lifecycle SHA-256 92bd157fd776ab08aa0dfef93f5aa14b5605b14ef84b4c99c1c3765b3ce9a772.
Outbox SHA-256 825f36c032d10535f91dd66a8e00a00328cd7f15b6c7935c77146d4d4213d8b4.
These are operator-reported local receipts, not signed attestation.
Do not repeat the lifecycle. Retain original private artifacts.

I04 accepted on 706be39, service CI 48645381698; exact synthetic BOM
readback, advisory freshness unverified. 11 of 12 ecosystem milestones
now have scoped evidence; only I12 interface is unspecified. Separate
profiles are not automatic production integrations. Hamza R4 passes
59 tests, but MCP/Code as Action are not delivered here.

C03: scripts/rc_vps_smoke.sh transfers a SHA-256-bound git archive of
the exact trusted RC revision to a new private root-owned VPS directory.
Explicit operator consent permits a fresh venv and Docker build (normal
package/base-image downloads may occur). No source from audit targets,
model requests, scan execution, existing volume mount, cutover or
automatic cleanup of unrelated resources. Uses the existing tested
actual HTTP/restart smoke on synthetic state. Before/after stable
container identities, running status and HTTP status are compared.
Run only on the authorized team VPS with trusted root SSH access and
strict host checking. Output receipt is distinct from actual CI
publication (C02) and production replacement. Keep private install and
smoke logs on failure; do not automatically rerun. No full reproducible
build claim (base image and apt inputs are not all digest-pinned).

C02 still needs authorized end-to-end trusted publication; do not
re-enable legacy raw export. C04, production cutover, frontend and
delivery remain open. No merge.

## VPS first attempt

Operator reports archive identity matched, 3424 MiB available RAM and
25003 MiB disk at diagnosis, Docker local socket, unchanged existing
service snapshot. Failure: `Loopback server failed to become ready`
inside the first HTTP start. No accepted restart receipt. Container was
removed by the old finally block; exact startup cause not established.
The next attempt preserves bounded private logs and a safe classifier
before cleanup, checks container exit/OOM and internal loopback and state
permissions. It does not change auth, permissions or network policies to
force a pass. One separately authorized retry, no accepted scan reruns.
