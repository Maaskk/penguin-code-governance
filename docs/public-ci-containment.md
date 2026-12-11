# Public repository CI containment

The source repository is public. Do not upload raw SARIF, scanner reports,
source excerpts, dependency inventories, credentials or private workspace data
to Actions artifacts. A public repository's workflow logs and artifact access
are a distinct exposure surface from source files.

This minimal default-branch patch preserves a same-repository two-scanner
check, with metadata-only projection from the trusted base. The initial PR
against a base without app/ci_status.py may fail closed; no raw upload is
permitted. The status counts describe reported scanner output, not independent
attestation. Fork PRs are excluded from this legacy scan path. PR comments are
opt-in, same-repository, exact current revision, and never infer counts from
artifact names. Legacy raw publication has no workflow_run trigger, no
credentials, and no download or VPS action. Manual dispatch is a no-op.
This is not C02 trusted publication acceptance.

Existing Actions artifacts, historic logs and Git history are not removed by
this patch. Repository owner must review and remove sensitive historical
material, rotate any exposed credentials, and keep external publication
disabled until a reviewed private admission path is ready. Public source
does not authorize access to private audit targets. No change to the VPS.

## Bootstrap from the old base

If the reviewed base does not yet contain app/ci_status.py, the workflow
records that prerequisite and skips head checkout, scanner execution and
artifact creation. Review this containment change before merging. The next
explicitly authorized test PR against the updated base can exercise the
metadata-only path. No head-supplied projector is used.
