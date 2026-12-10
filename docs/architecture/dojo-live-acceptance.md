# Explicit live synthetic lifecycle

After a successful app.dojo_install, app.dojo_live_acceptance independently
rechecks the prepared plan and exact running seven service container IDs,
pinned local image IDs, project labels, nonprivileged mode, dedicated network
and published host ports. It does not use an arbitrary URL supplied by the
operator. The only destination is the installed literal IPv4 loopback port.

The operator explicitly authorizes a new disposable scope and the accepted
synthetic lifecycle. Before credential use, each of the three accepted
artifacts is verified locally. Choose --authorize-local-admin-token to obtain
a local API token with the generated admin credential, or --prompt-token for
a hidden terminal prompt. If the upstream instance requires a password reset
or disables token issuance, no scope is created; obtain a token locally and
use the prompt mode. Never paste a token or generated password into chat.

Creates a fresh product type, product and engagement via explicit API calls;
read back exact IDs, names and relationships. The upstream serializers and
model fields were inspected at the reviewed 3.6.0 commit. No selection by
name, automatic import scope creation, or remote fallback. The private
synthetic-lifecycle/receipt.json records each attempted scope write before
sending it. An uncertain/partial scope or import is never automatically
retried. The shared SQLite outbox protects the six exact import/reimport
plans against duplicate POST. No automatic deletion or closure.

Expected result: three imports, three reimports, six reconciled history
records, zero replay writes and zero private repository exports. No actual
DefectDojo parser acceptance until this runs on the operator's instance.

Reconciliation now rejects duplicate finding-action rows and background import acknowledgements. It records SHA-256 over sorted numeric finding identities per action, not raw finding contents. For each reimport, the exact originally created finding set must be observed as untouched, with no created, closed or reactivated findings. Equal counts alone no longer establish lifecycle success.

## RC worker continuation (I01)

Use the existing exact bound, running disposable instance only. The fixed
`--rc-worker-lifecycle` profile admits only RC_ACCEPTED_RECEIPT and creates
one distinct scope and `synthetic-lifecycle-rc-worker` outbox/receipt. It
requires the original completed lifecycle and binds its unchanged receipt
hash before and after the import. The legacy profile accepts only its
original receipt. Neither profile permits replay of a partially attempted
scope creation. No installation or new scanner calls. A stopped or replaced
service fails closed; never bypass the binding. Use the same flag with
`python -m benchmark.dojo_receipt_audit` for an independent offline audit.
Do not use the flag to retry an uncertain attempt. Real RC lifecycle remains
pending until executed on the operator's already authorized instance.
