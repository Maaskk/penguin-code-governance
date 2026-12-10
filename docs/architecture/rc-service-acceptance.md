# RC actual service acceptance

Two new CI profiles are independently bounded and use actual services,
not simulated HTTP. Dependency-Track 4.14.0 runs on a disposable runner
with 4 GiB container limit, 5 GiB available-memory preflight, private
internal Docker network, random loopback host port and isolated volume.
Provision only the newly created fixture instance: change default admin
password, create scoped team, grant BOM_UPLOAD / VIEW_PORTFOLIO,
create one exact project, submit one synthetic BOM through the existing
reservation and readback adapter. No private source, no external advisory
freshness claim, no production approval. Clean up only generated resources.
If readiness fails, keep the failure visible; do not bypass isolation.

The deployment smoke builds the actual server Dockerfile and uses its
default nonroot UID. A trusted host worker processes an admitted authored
candidate offline through real authenticated HTTP. Replace container
with the same immutable image and verify persistent job, trace, human
decision, isolation and duplicate prevention. No new SAST scan; this
is deployment packaging and persistence acceptance on CI, not on the VPS.

I01 new RC export is separate from this CI, since its pinned original
artifacts reside on the operator Mac and the prior DefectDojo instance
requires explicit consent. Existing source and outbox are preserved.
