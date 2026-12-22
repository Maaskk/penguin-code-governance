# Install and operate the release candidate

Use the approved source revision and the private delivery manifest. Match
archive and member SHA-256 values, image ID and release label before install.
Keep the candidate and last accepted image by immutable ID. Build and test
only the trusted engine source. Keep the state and evidence outside the
source checkout.

## Offline service

The baseline uses Python 3.12, Linux, Git, local SQLite and a private
directory. From the release root on a connected preparation host, create
a Python 3.12 virtual environment and download the pinned wheel set for
the target platform.

~~~bash
python3.12 -m venv /absolute/private/release-venv
/absolute/private/release-venv/bin/python -m pip download --only-binary=:all: \
  -r requirements-release.txt -d /absolute/private/wheelhouse
~~~

Record the wheel SHA-256 inventory and verify it on the offline host.
Run the same environment creation there, then install with
`python -m pip install --no-index --find-links /absolute/private/wheelhouse -r requirements-release.txt`
and run `python -m pip check`. Keep the target platform and wheel inventory
with the receipt. The Dockerfile pins its base image and direct runtime
packages. The apt inputs and container transitive resolution still vary
unless the reviewed image itself is retained.

As the dedicated OS account, create two private 0700 directories and set
the variables from [the example](operator.env.example) in a private
environment. Provision reviewers and viewers on that same database,
using a separate scope for each account. The account CLI prompts for the
password. Run the following from source with the chosen venv activated.

~~~bash
umask 077
export AUDIT_DB=/absolute/private/state/audit.db
export PENGUIN_AUTH=accounts PENGUIN_OFFLINE=yes APPSEC_HOSTED_OPT_IN=no
export PYTHONPATH=deploy:app
python -m deploy.accounts reviewer reviewer --repo OWNER/REPOSITORY
python -m deploy.accounts viewer viewer --repo OWNER/REPOSITORY
python -m uvicorn server:app --host 127.0.0.1 --port 18080
# In a second console with the same exports:
python -m deploy.audit_worker --state /absolute/private/worker --watch
~~~

Access the loopback service through the approved SSH tunnel. Check an
authenticated reviewer GET to /api/runs, anonymous 401, cross-repository
404 and viewer write denial. An authorized operator can enqueue an
authored admitted-evidence/offline fixture to verify worker readiness and
the collect, correlate, investigate and report trace. Start with
admitted evidence. Optional scanners and providers require an approved
input policy and separate activation. The worker registry is absent by
default and the hosted-provider opt-in is disabled.

For Docker, use the approved immutable image and a fresh private state
mount. The server runs as UID 65534, with 0644 read-only application
files and 0700/0600 state owned by the runtime UID. Use the same numeric
account for the host worker where practical. Use a read-only root,
cap-drop ALL, no new privileges, a small /tmp tmpfs, bounded memory/CPU/PIDs,
and a loopback port. The runnable example for these settings is
`benchmark.rc_deployment_smoke`. Never mount an existing production state
directory into a smoke container.

## Backup and two-image acceptance

Use `python -m app.workspace_recovery backup --source PRIVATE_DB --directory NEW_BACKUP --private-data-consent`,
then `python -m app.workspace_recovery verify --directory NEW_BACKUP` and
`python -m app.workspace_recovery restore --directory NEW_BACKUP --destination NEW_DB --private-data-consent`.
Check integrity, current human-review history and scoped reads. Preserve
a fresh consistent backup after release-era human events.

On the authorized disposable host, the two-image rehearsal requires that
both local images already carry the exact reviewed OCI revision labels.
The earlier engine checkout must be clean and at the previous revision.
Run as the authorized operator with the actual private scratch path
and the actual local Unix Docker socket.

~~~bash
python -m benchmark.rc_deployment_smoke --output NEW_PRIVATE_SCRATCH \
  --revision CANDIDATE_FULL_COMMIT --candidate-image sha256:CANDIDATE_IMAGE_ID \
  --previous-revision PREVIOUS_FULL_COMMIT --previous-image sha256:PREVIOUS_IMAGE_ID \
  --previous-engine PREVIOUS_TRUSTED_CHECKOUT --docker-endpoint unix:///LOCAL_SOCKET
~~~

This builds a fresh authored workspace, operates on disposable copies and
stops on incompatible schema or scoped history. Require both image IDs,
later human events, a previous-worker job and roll-forward idempotence in
the receipt. The separately authorized VPS launcher checks unchanged
existing service snapshots and requires appsec.rc-vps-smoke.v2. A local
Docker rehearsal does not authorize an in-place production downgrade.

## Private publication

In the owner-approved private environment, select a same-repo fixture PR
and record exact repository/PR numeric IDs, base tip, head, merge base,
draft state and reviewed worker digest in the private approval JSON.
Derive merge base from the approved local Git mirror. Check the pinned
local inputs and authorize the local worker separately. Keep its sealed
result on the private destination and use a read-only GitHub token only
if required.

~~~bash
python -m deploy.pr_admission --job PRIVATE_SEALED_JOB --database PRIVATE_DB \
  --trusted-identity PRIVATE_APPROVAL_JSON --admit-private
python -m benchmark.verify_private_pr --job PRIVATE_SEALED_JOB --database PRIVATE_DB \
  --repo OWNER/REPOSITORY --number PR_NUMBER --head FULL_HEAD --review-id REVIEW_ID \
  --loopback http://127.0.0.1:18080 --accounts REVIEWER VIEWER OTHER_SCOPE
~~~

Record the independent database audit and named scoped HTTP receipt.
The verifier sends read-only loopback requests and prompts for passwords.
No report or credential is sent through a public Actions artifact.

## Optional release evidence tools

- `python -m benchmark.rc_guided_demo` runs a disposable local Git and
  SQLite walkthrough, with the option to record an authored decision.
  It reuses the actual app and worker without a GitHub pull request.
- `python -m benchmark.rc_scorecard --report SCORECARD_JSON --sha256
  APPROVED_SHA --repo github.com/OWNER/REPOSITORY --revision FULL_COMMIT`
  presents an existing public Scorecard as a separate hygiene report.
  Unknown scores remain null. This invokes no scanner and does not
  participate in release decisions.
- The delivery packager accepts `--worker-python /absolute/venv/bin/python`
  to include a separate inventory of the installed Python worker
  packages and their declared license metadata. Record both the inspected
  image inventory and the exact platform wheel hashes. [License decision sheet](NOTICE-DECISION.md)
- Use the [operator closure sheet](OPERATOR-CLOSURE.md) for the
  two-image wrapper and the remaining authorization gates.

## Academic V1 persistent service

Use a separate image, container, service unit, SQLite state and backup
directory. Match the image revision label and digest before starting.
Bind the API to a free host loopback port and use a strict SSH tunnel.
A shared public HTTPS route needs a separately approved ingress and
certificate. Keep existing services and firewalls in place.

The API image runs as UID 65534. The systemd worker needs access to the
same private SQLite directory and files. On a host using that numeric
identity, put the release behind a root-owned directory traversable by
a project-only supplemental group assigned to the worker. Do not add
the user to the Docker group. Use an independent 0700 worker directory,
a read-only systemd sandbox with explicit write paths and restart on
failure. Set `APPSEC_COURSE_PYTHON` to the dedicated MCP interpreter
and set `APPSEC_COURSE_PROFILES=public_course_mcp` on an MCP-only API.
An explicitly configured API returns 503 for unavailable course
profiles. The analytics profile requires separate access to the exact
already-reviewed guest on a local engine. Keep the socket out of the API.

For Linux x86_64 with CPython 3.12 and glibc 2.34+, install both the
worker and MCP from the verified platform wheelhouses. Use independent
environments and run `pip check` on each.

~~~bash
python3.12 -m venv PRIVATE_MCP_ENV
PRIVATE_MCP_ENV/bin/pip install --no-index --find-links PRIVATE_MCP_WHEELS \
  --only-binary=:all: --require-hashes -r docs/course/requirements-mcp-linux312.txt
PRIVATE_MCP_ENV/bin/pip check
~~~

Seed only an approved authored report or the report generated from the
packaged public admissions module. Pass an explicit repository scope
when provisioning every account. Keep hosted model opt-in off, keep
the repository worker registry unset, and use the actual session's
authenticated jobs screen to verify the worker can complete a fresh
job. `APPSEC_TEST_COURSE_GUEST=yes` makes the analytics tests mandatory
on an approved engine. A missing pinned image in that mode fails.

For a local rehearsal on Docker Desktop, the optional environment setting
`APPSEC_COURSE_IMAGE_PROFILE=python312` selects the immutable Python 3.12
base already pinned in `deploy/Dockerfile`. The default `original` selects
the historical image. Both profiles require a preloaded image with the
expected ID. The analytics runner uses a local Docker socket, disables
networking and image pulls, and checks each result against a reference.

To verify the optional course tests, set `APPSEC_COURSE_PYTHON` to the
absolute path of the separate Python interpreter with the MCP SDK, then run

```bash
PYTHONPATH=tests "$APPSEC_COURSE_PYTHON" -m unittest test_course_mcp test_course_demo
APPSEC_TEST_COURSE_GUEST=yes APPSEC_COURSE_IMAGE_PROFILE=python312 PYTHONPATH=tests python -m unittest test_course_analytics test_r7_course_worker
```


### Premium workspace asset delivery

Build the source at the exact release commit with the frozen frontend
lock and run `python deploy/frontend_bundle.py deploy/frontend-dist` in the
release environment. The command seals the bundle and prints the manifest
SHA-256. Preserve the tracked source archive and the sealed asset directory
as separate release inputs. The existing flat Docker COPY boundary remains
in place. The worker's executable inputs and database schema are unchanged
by the frontend.

Mount the validated asset directory read-only at `/frontend`. Set
`REVIEW_REACT_WORKSPACE=1` and `REVIEW_REACT_ASSET_SHA256` to the approved
manifest SHA-256. The asset mount contains only `index.html`, the Vite
`assets/` directory and the sealed manifest. The API checks those bytes
before serving them. Verify `/workspace/app/`, a case and a job deep link,
an asset, and the classic `/workspace` over the existing authorized tunnel.
Missing assets and unsupported paths return 404. A bundle verification
failure returns 503 without blocking the classic workspace.

Retain the previous API image and container configuration. Before switching,
verify an online state backup on a separate path and exercise both images
on disposable state. To roll back, restore the previous API container
against the same live state. Avoid DB replacement during frontend rollback.
The worker remains supervised under the original runtime. Keep public
ingress disabled until the separately reviewed HTTPS configuration is verified.
