# Consolidated release batch 02

Baseline dce497a passed eight operator RC tests on the Mac. This batch
contains five implementation commits: 98234d9 (full scanner worker and
cancellation), 5d151af (native tools and evidence reconciliation),
6811f24 (full-worker fixture and OpenTelemetry), 1d72194 (five ecosystem
adapters), 58a20a0 (pinned image preparation and integrated fixture).
The latest integration roadmap and accepted 236-case benchmark are merged
here without changing the original Codex worktree.

One acceptance command, from the reviewed RC worktree:

    RC_PYTHON=/absolute/venv/bin/python RC_TRIVY_CACHE=/absolute/trivy-db \
      RC_ECOSYSTEM=1 RC_ECOSYSTEM_DOWNLOADS=1 RC_OTEL=1 bash scripts/rc_backend_batch.sh

Install requirements-telemetry.txt into the selected test environment
first if requesting OTel. Downloads are explicit and public (five exact
release images and PyPI OSV archive if absent); pinned image digest and
actual version are checked, never latest. Existing Trivy cache and pinned
core scanner images required. No hosted calls; private data never leaves
the worker. Results/logs remain under a fresh private directory. The
full-worker fixture uses real scanners and in-process authenticated HTTP,
not an actual server deployment. The separately existing loopback Docker
RC smoke remains required for C03.

Current state: B01/B02 recovered and eight initial tests passed; B03/B04/
B05/B07 and I02/I03/I06/I07/I08/I11 implemented in this RC. Acceptance is
not inferred from the new source. The current integration path protects
metadata-only CI; the old main publication failure was a missing legacy
raw artifact, not a VPS connectivity error. Existing DefectDojo pilot
remains accepted historically, no new remote import attempted. The rest
of the frozen roadmap is unchanged. No frontend or production changes.
