# Academic V1 HTTPS ingress
Base 69d604baff50007247d30301c550351caf08e30c. APPSEC_PUBLIC_HOST is optional and validated at process import. Supply exactly one lowercase ASCII DNS hostname with no scheme, wildcard, port, path or trailing dot. Invalid configuration fails startup. Loopback access continues to support the existing SSH route.

The outer ASGI layer checks the single raw Host header before Basic authentication. The public authority must match exactly, with no port suffix. Forwarded and Cloudflare identity headers grant no authority. Public browser mutations need an exact HTTPS Origin. Duplicate/null/cross-site/malformed origins fail. Authenticated non-browser clients retain existing support for requests without Origin and Fetch Metadata. All HTTP responses carry private, no-store and nosniff, including authentication and host errors. Container packaging includes ingress.py.

## Local acceptance
New targeted suite has 12 tests. Combined command uses test_https_ingress, test_workspace_api and test_rc_public_workflow. A first WSL source-citation test failed because the shared local clone had a Windows alternate-object path. A process-local GIT_ALTERNATE_OBJECT_DIRECTORIES pointing to the complete clone fixed evidence access. The second combined run discovered 24 tests, 23 passed and one skipped for absent Linux Node. Exact commands and final rerun are recorded in the delivery comment. No new scanner benchmark ran.

## Operator prerequisite and remaining receipt
The approved hostname, eligible student registrar account, approved Cloudflare zone and Access identities, authorized VPS session and private runbook have not been supplied. Public DNS, TLS, Access policy, app authentication behind Access, listener binding, backup/restore, persistence, connector restart and service inventory are not_run. The VPS port must come from the runbook. The client's forwarded 18821 is insufficient evidence of the origin port. No final public URL is available.

After authorization, verify the actual listener and deployed revision, take the runbook's coherent SQLite backup and test restore on private disposable state, prepare the exact new candidate image, and set APPSEC_PUBLIC_HOST in the application service. Prepare Access for the entire hostname with explicit allowed identities before enabling the route. Preserve Host on the tunnel and bypass edge caching for the whole hostname. Keep named Basic-auth accounts and repository scopes.

Use a dedicated non-root connector and a private token file. Verify the installed cloudflared supports token-file and validate only the new unit. Keep origin HTTP bound to loopback. Run the package's external acceptance matrix and distinguish Access refusal from app 401. Preserve unrelated services and the SSH fallback. Record domain ownership, actual first-year cost, renewal cost and expiration privately.

If ingress validation fails, stop only the dedicated connector or its route while retaining Access. Restore the previous service config/image under the operator runbook. Preserve new human events. Database restore needs explicit coordination because an older backup could discard decisions.

## Sources verified 11 December 2026
- GitHub Student Developer Pack domain offers require account eligibility and registrar confirmation. No name availability or account-specific zero price has been verified. https://education.github.com/pack?tag=Domains
- Cloudflare self-hosted Access requires an active zone and an Allow policy. https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/
- Supplied domain work package, files 00 through 06, defines the external acceptance matrix and ownership approvals.
