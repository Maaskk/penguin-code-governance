# DefectDojo v2 adapter (public development scan only)

Primary API: https://docs.defectdojo.com/automation/api/api-v2-docs/
Supported parser: https://docs.defectdojo.com/supported_tools/parsers/ (Semgrep JSON Report).
One-way adapter is implemented but no real server provisioned or live import validated.

Default dry-run:
    python -m app.defectdojo_adapter ~/Downloads/sqli-baseline-evidence.zip --engagement 1

The engagement in a dry run is illustrative. Live requires an existing operator-approved engagement, explicit test for reimport, server URL/token configured in APPSEC_DOJO_BASE_URL and APPSEC_DOJO_TOKEN, APPSEC_DOJO_PUBLIC_EXPORT_CONSENT=yes, --send and private --outbox absolute path. No automatic publication. HTTPS or loopback HTTP, no redirects/proxy forwarding, no credentials persisted. Original archived public report only, pinned hash, no auto-create, close_old_findings=false, do_not_reactivate=true, verified=false. The operator must verify destination/test mapping and server-level policies first; the adapter is not tenant authorization or live scope discovery. It reserves exact destination/plan before POST and records acknowledgement or uncertain status; no automatic replay, even on timeout or error. Acknowledgement is not lifecycle completion. Reconcile via remote test/import history manually before any retry. The server may use asynchronous processing; confirm actual findings and import state. Do not create a different outbox to bypass uncertainty. Test import/reimport against disposable instance, repeated dedup/closure safety, auth, real scope matching, and server capacity before production. No additional VPS or paid Pro feature assumed. No automatic closure or external human decision sync.
