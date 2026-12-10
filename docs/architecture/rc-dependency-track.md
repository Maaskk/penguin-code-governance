# I04 Dependency-Track optional fixture interoperability

The supported API contract is pinned to Dependency-Track 4.14.0
(Apache-2.0). The upstream tag's BomResource, ComponentResource and
MetricsResource define PUT /v1/bom, GET /v1/bom/token/{uuid},
GET /v1/component/project/{uuid}, GET /v1/metrics/project/{uuid}/current.
The local service is operator-managed; the adapter does not install or
start a heavy second platform on the VPS. Review the upstream deployment
memory requirements first: https://docs.dependencytrack.org/getting-started/deploy-docker/

Use a dedicated disposable project named appsec-rc-fixture, version equal
to a pinned 40-character release commit. Obtain its UUID and a dedicated
API key with BOM_UPLOAD and appropriate read permissions. Put the key in
a mode-600 file under a mode-700 directory. Never paste the key in logs.
The adapter connects only to literal 127.0.0.1 on an explicit port, never
redirects or uses proxies, only sends the authored one-component synthetic
CycloneDX BOM, checks exact project scope and empty initial inventory,
and reserves the upload before dispatch. No auto-create, deletion,
production export, repeated POST/PUT or automatic compliance decisions.

Dry run:
python -m app.dtrack_fixture --port PORT --project UUID --revision SHA \
  --key-file PRIVATE_KEY_FILE --output NEW_PRIVATE_OUTPUT

For an authorized disposable instance add --authorize-synthetic-upload
and use a fresh output directory under the same private parent (shared
reservation). The API acknowledgement and token polling are not proof of
import by themselves; require exact project and component readback.
Risk metrics are reported as returned, not as verified fresh intelligence.
An uncertain upload is manual reconciliation, not permission to delete
the reservation. Four unit tests use a fake client, not a real service.
Live instance acceptance remains unverified. No credentials or service
configuration are committed. This is an optional operator profile, not
an automatic worker job.
