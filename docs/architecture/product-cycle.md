# Consolidated terminal acceptance cycle

Run benchmark.product_cycle with the exact private PR job, admitted database,
existing review session and historical runtime gate/receipt/image. No browser,
password prompt, model, scanner or deployment by default. A new private result
directory holds a fresh offline gate, each stage receipt and final summary.
Use --reuse-gate only for an already sealed gate at the exact current clean
engine revision, with the exact current test inventory and full recovery and
rollback evidence. Historical runtime evidence is reusable only for byte-identical
deployment payload, not a new runtime execution.

A failed gate does not prevent independent read-only review, runtime comparison
or fresh Docker resource checks. It prevents optional live installation. All
four explicit Dojo options must be supplied to authorize a fresh dedicated
installation, public registry requests, pinned image downloads and synthetic
scope/import writes. The original private report is never exported. A resource
budget failure produces live_dojo_pending, not an offline evidence failure.
An incomplete or existing pilot directory requires operator inspection, never
automatic retry. No credentials or raw server logs are printed.

The summary distinguishes verified_offline, verified_with_live_dojo,
live_dojo_pending and incomplete. Neither is production approval.
