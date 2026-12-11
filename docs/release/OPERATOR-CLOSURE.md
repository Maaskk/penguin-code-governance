# Owner actions for final closure

Prepare each action separately. Keep credentials, paths, receipts and
target data private. Use exact reviewed commit IDs and retain the
existing successful receipts.

## C01 Public CI

The active default branch still requires containment owner review.
Review #16 before any workflow disable or merge. Preserve the private
artifact and log inventory. Confirmed credential exposure requires
private incident handling and revocation or rotation. Artifact and log
removal require a separate decision after preserving evidence.

After containment lands, approve one same-repository authored fixture
PR and its exact base/head. Confirm the reviewed base contains the
projector. Inspect status and comment on that specific run. A green
workflow with a skipped metadata step records a skip. The privileged
comment relies on run/job status and fresh PR identity, without
downloading or executing any PR artifact. Keep comments opt-in.

When GitHub lists exactly the expected bounded penguin-status artifact,
download that metadata member only. Save GH API responses for the
workflow, run, PR and artifact listing privately. Compare the actual
numeric IDs and exact base/head to the approval. Then validate.

~~~bash
python -m app.ci_status verify-status \
  --repo OWNER/REPOSITORY --workflow WORKFLOW_JSON --run RUN_JSON \
  --pr PR_JSON --artifacts ARTIFACT_LIST_JSON --status STATUS_JSON
~~~

Stop on a stale identity, missing/surplus artifact, unsupported schema,
oversized artifact or ambiguous PR. Use the result as workflow status
only. The final C01 decision requires an owner-authorized run and
its scoped results.

## C02 Private publication

Authorize the authored same-repo test PR, selected source scope, worker
and private destination separately. In the reviewed engine, compute
worker_identity from app.product_pr. In the reviewed mirror, determine the
unique Git merge base for the approved full base and head. Fill the
private approved identity JSON with repo, number, pr_id, repository_id,
base_tip, head, draft, merge_base and worker_sha256. Match all values
before execution. A token, if needed, goes in a short-lived read-only
private environment. Enter it through an unlogged secure prompt.

With the approved worker, create a fresh private directory outside the
target checkout and run only the local scanner path. Supply --draft only
when the approved PR is draft. Supply exact reviewed catalog/cache,
Bandit image ID and one --secret-path per approved restricted file.

~~~bash
python -m app.trusted_pr --repo OWNER/REPOSITORY --number PR_NUMBER \
  --pr-id PR_ID --repository-id REPOSITORY_ID --base-tip BASE_COMMIT --head HEAD_COMMIT \
  --job NEW_PRIVATE_JOB --checkout TRUSTED_LOCAL_MIRROR --catalog PRIVATE_CATALOG \
  --bandit-image-id sha256:APPROVED_IMAGE_ID --trivy-cache VERIFIED_LOCAL_CACHE \
  --secret-path AUTHORIZED_PRIVATE_MARKER_PATH --authorize-private-scan
python -m deploy.pr_admission --job PRIVATE_SEALED_JOB --database PRIVATE_DB \
  --trusted-identity PRIVATE_APPROVAL_JSON --admit-private
python -m benchmark.verify_private_pr --job PRIVATE_SEALED_JOB --database PRIVATE_DB \
  --repo OWNER/REPOSITORY --number PR_NUMBER --head HEAD_COMMIT --review-id REVIEW_ID \
  --loopback http://127.0.0.1:18080 --accounts REVIEWER VIEWER OTHER_SCOPE
~~~

The second command performs two independent currentness reads around
seal verification. Before any replay, reconcile incomplete or unknown
outcomes, including timeouts. Match private reviewer and viewer readback,
cross-repository denial and a stable review ID on safe replay. Local
fixture results cannot close the live publication gate.

## C03 Team two-image rehearsal

The earlier team same-image restart and restore receipts stay accepted
at their recorded revisions. The earlier smoke removed its generated tag.
Have the operator verify the approved OCI revision labels and local
image IDs for both candidate and previous release. Prepare clean exact
engine checkouts and a private root-owned scratch parent separately.
If an image is missing, obtain owner approval for an isolated build.

On the authorized host, with a verified SSH connection and configured
private Python environment, run from the clean candidate checkout.
The wrapper uses only already available images on a local Unix socket.

~~~bash
python -m benchmark.rc_team_rollback --private-parent PRIVATE_SCRATCH_PARENT \
  --revision CANDIDATE_COMMIT --candidate-image sha256:CANDIDATE_IMAGE_ID \
  --previous-revision PREVIOUS_COMMIT --previous-image sha256:PREVIOUS_IMAGE_ID \
  --previous-engine PREVIOUS_TRUSTED_CHECKOUT --docker-endpoint unix:///VERIFIED_LOCAL_SOCKET \
  --authorize-isolated-vps-rollback
~~~

Require verified_isolated_vps_two_image_rollback, a private bound
deployment receipt and unchanged existing services. Keep any failure
receipt and logs private. Resolve incompatibility before another
authorized attempt. The rehearsal operates on a disposable database
and leaves production recovery to the independently reviewed runbook.

## C04 and release approval

- Obtain Hamza’s reviewed runtime delivery with actual worker receipts.
  Obtain the frontend source ZIP, frozen lockfile and attribution from
  its owner. Integrate on the clean release candidate and retain the
  classic UI. Run role/isolation, source unavailable/restricted, worker,
  integration-offline, and export API checks. Exercise browser loading,
  empty, error, 401/403/404/409, draft preservation on conflict, keyboard
  navigation and deep links at 1440, 1024 and 390 pixels.
- Provide exact ScopeForge contract or an explicit eligible waiver.
  Record owner approval for any other proposed waiver individually.
- Independently approve the new unseen evaluation scope and provide the
  blinded case/label custodian and reviewer-time participants.
- Approve source licensing and third-party redistribution after
  contributor and dependency review. Review the proposed tag and
  approved exact evidence before any production decision, merge or tag.

## Academic V1 review path

Use the dedicated academic review base for the draft integration PR.
The scan workflow excludes that base so a draft cannot invoke the
legacy publication chain. Source review and fixture CI are separate from
the C01 and C02 owner decisions above. Keep checkout, SSH parameters,
account passwords, SQLite state, and restore/restart evidence in the
private operator handoff. Reuse existing accepted historical evidence at
its recorded scope.
