# Hamza intelligence R2 handover Â· 2026-12-09

Implementation is ready for independent review in [draft PR #8](https://github.com/Maaskk/penguin-code-governance/pull/8), opened under HamzaElhaddaji; official full-feed acceptance is incomplete. No merge, deployment or operational admission was performed. This is an intelligence-only follow-up to [PR #7](https://github.com/Maaskk/penguin-code-governance/pull/7); keep that PR open until coordination.

## Branch, storage and checkpoints

- Branch: `hamza/r2-intelligence-quality`.
- Reviewed R1 baseline: `633e1f995cc1eb4e28a9aadf3e741684209a9ee9`.
- Pinned integration: `dbfc12abf303714be09aee26791c12b0f40b4a5a`.
- Conflict-free merge rehearsal: `fa71ae7`.
- Core fixes: `36ac704`; resource profiles, scale and CERT-FR: `e4d3c35`; admitted-report binding and CPE literal normalization: `9d7b76e`.
- Checkout: `D:\Downloads\Penguin\workspaces\penguin-r2-intelligence`.
- Environments, caches, temporary data, handoff extraction and full evidence: sibling directories under `D:\Downloads\Penguin`. The C: source checkouts were preserved. D: root ACL denies ordinary writes; its Downloads subtree is writable. No paid service was used.
- Acceptance commit and per-file hashes are in [acceptance.json](research/hamza-intelligence-r2/acceptance.json). The final documentation commit follows these tested implementation checkpoints.

## Review resolutions

| Review | Change | Reproduction / regression |
| --- | --- | --- |
| R2-01 | Proven advisory identity groups, per-group conflict and positive-evidence retention; v2 receipt and explicit v1 rejection. | `app/advisory_identity.py`; `tests/test_intelligence_r2.py` A01â€“A03 and v1 rejection; quality alias collision/withdrawal tests. |
| R2-02 | Defensive nested OSV shapes, bounded package/range fields, versionless PURL agreement; invalid fields unknown. | `app/dependency_assessment.py`; A04â€“A06; malformed-shape, invalid withdrawal and PURL quality tests. |
| R2-03 | Exact reviewed mapping bound to component/repo/revision/PURL/CPE/version, independent platform comparators, scoped completeness and bounded branch traces. | `app/dependency_mapping.py`; N01â€“N07 and asserted-mapping quality test. |
| R2-04 | Actual source/kind/format/provenance retained; unsupported and incomplete projections unknown. | `app/intelligence_cli.py:CatalogBatch`; S01/F04; catalog selector tests. |
| R2-05 | Pinned immutable SQLite descriptor/session, identity/hash checks before and after each batch, WAL/sidecar rejection. | `app/snapshot_session.py`; S02â€“S05; replacement-during-read and exactly-two-hashes-per-batch tests. |
| R2-06 | Configurable bounded profile, metadata-only official probe, storage accounting and explicit archive consent. | `app/cpe_profile.py`, acquisition/documents/snapshot modules; F01â€“F03; scale/recovery evidence. Official data acceptance still incomplete. |
| R2-07 | Exclusive touching ranges supported, inclusive overlap rejected, complete explicit versions ordered per ecosystem. | A07â€“A09; quality PEP440 equivalent version and malformed version tests. |

The initial independent 29-test review reproduction had seven failures and 16 errors. All 28 supplied vector scenarios now pass, plus explicit v1 rejection. Original R1 test assumptions changed only where contracts intentionally changed: unrelated IDs no longer conflict, NVD tests require reviewed scoped mapping, catalog identity mismatch is rejected on opening the reader. Shared catalog, runtime, operational APIs, frontend and release code were not edited for these fixes.

## Verification

| Check | Actual result |
| --- | --- |
| Merged intelligence baseline | 53 tests, 0 failures/errors/skips, 9.125 s. |
| Final intelligence acceptance at 9d7b76e | 99 tests, 0 failures/errors/skips, 14.430 s. |
| Supplied vectors | 28/28 mapped to successful executed tests. |
| Pinned operational integration inventory at 36ac704 | 40 suites, 220 tests: 213 passed, 7 skipped, 0 failures/errors, 248.489 s. |
| Authored admitted-report example | Assessment and verification succeeded; scope, source, snapshot, input and physical-digest tampering rejected; inventory unchanged. |

Integration uses the actual `benchmark.product_pr.SUITES` inventory, not a handpicked subset. The seven skips are two product-investigation and five SQL-read-flow tests requiring a JDK. No scanner/live model gate was exercised. Later implementation commits changed only isolated intelligence modules; operational integration evidence retains its exact earlier commit instead of being labeled as rerun.

Initial integration attempts on D:'s Windows-mounted filesystem failed because private temporary directories appeared as mode 0777. Tests then ran as a non-root user with temporary files on a disposable 2 GiB ext4 image stored on D:. That corrected the filesystem precondition without editing operational checks. Failed attempts remain in local artifacts. No production database was used.

Environment: Ubuntu/WSL Python 3.12.3, SQLite 3.45.1, x86_64. Intelligence libraries: packaging 25.0, semantic-version 2.10.0, packageurl-python 0.17.6. API integration dependencies: FastAPI 0.115.12, httpx 0.28.1, uvicorn 0.34.3. Windows Python is used for the committed standalone example with the same intelligence pins.

### Reproduction

From a fresh checkout with `requirements-intelligence.txt` installed:

```sh
bash scripts/product_intelligence.sh --output /new/private/directory/acceptance
python scripts/intelligence_integration_check.py --output /new/private/directory/integration
python scripts/intelligence_scale_check.py --output /new/private/directory/scale
python scripts/intelligence_example.py --output /new/private/directory/example
python -m app.intelligence_cli cpe-probe --directory /new/private/directory/meta
```

Use Linux private temporary directories for the inherited integration suite. Install the existing application dependencies and JDK to exercise its optional Java cases. Output directories must not exist. The example explicitly uses authored SBOM/Trivy payloads and a fabricated advisory identifier as a test fixture; it is not production data. [Request](research/hamza-intelligence-r2/example/request.json), [receipt](research/hamza-intelligence-r2/example/receipt.json), [verification](research/hamza-intelligence-r2/example/verification.json). Its logical snapshot is labeled authored and has no physical catalog database. Receipt physical-digest tampering is tested independently.

### Scale evidence

| Authored dictionary rows | Import seconds | Rows/s | Database bytes | Peak RSS bytes | Query p50/p95 ms |
| --- | --- | --- | --- | --- | --- |
| 1,000 | 1.160 | 862.8 | 630,784 | 29,069,312 | 0.0034 / 0.2475 |
| 10,000 | 5.430 | 1,841.6 | 5,967,872 | 30,740,480 | 0.2112 / 0.4614 |
| 100,000 | 53.192 | 1,880.0 | 59,686,912 | 31,203,328 | 0.5630 / 1.0804 |

Each subprocess imported one authored criteria record in addition to dictionary rows, verified indexed ID query plans and integrity, interrupted/resumed another snapshot, and confirmed previous snapshot bytes unchanged. Queries were 500 seeded warm indexed lookups inside one verified batch. Whole-file session hashing is outside individual lookup latency and is reported separately. These measurements are local generated-feed evidence, not official-scale performance.

## H11 source coverage and freshness

| Source | Supported fields / status | Evidence and limits |
| --- | --- | --- |
| NVD CVE | Existing catalog source facts and bounded v2 configuration matching. | Explicit IDs only; mapping/environment required; unsupported logic unknown. No complete live CVE claim. |
| NVD CPE / Match | Immutable chunked fixture importer, exact lookup/links, resume and profiles. Official META capture succeeded. | Full official feeds not downloaded; checksum domain and actual chunk headers unverified. |
| OSV | Explicit complete raw package/range/version inputs with aliases, withdrawal and package identity. | npm/PyPI subset; old lossy catalog projections remain unknown. No live bulk OSV refresh or comprehensive advisory coverage. |
| CERT-FR avis / alerte | New bounded local capture refresh, detail/index linking, revisions, cached unchanged records, CVE relations and raw hashes. | Five adapter tests; explicit as-of/max-age/skew, stale/future/unknown timestamps, partial/invalid detail states, index shrink and clock regression guards. No live CERT-FR capture acceptance. |
| ANSSI | Authority attribution through CERT-FR public advisories. | No separate ANSSI-wide feed or universal coverage. |
| CWE / ASVS / KEV / EPSS | Existing pinned catalog readers retained without rewriting. | Metadata/lookup support, not applicability or freshness guarantee. |

CERT-FR snapshots record previous identity and retain immutable local raw evidence; index removal does not close a finding. Freshness is evidence-driven, including timezone-unknown and future timestamps, not a silent success. Licensing/redistribution terms must be reviewed before publishing raw captures.

Official META GETs at 2026-12-09T19:51:17Z declared dictionary 85,728,268 compressed / 920,024,333 expanded bytes and match 941,725,606 / 4,158,922,578. Default fixture budget correctly reported over_budget and downloaded zero archives. The declared expanded sizes are not tar-block aligned; fixture SHA interpretation cannot be assumed for these feeds. See [source probe](research/hamza-intelligence-r2/source-probe.json) for exact upstream hashes and fields. An additional ~1.03 GB download was requested for approval; no answer has been received. D: capacity removes the earlier disk shortage but does not establish checksum semantics or archive consent.

## Remaining coordination

1. Independently review v2 semantics and agree operational admission/authentication before wiring this local CLI into shared APIs. Mapping authority and environment completeness remain local attestations.
2. Approve large official archives, verify upstream META hash domain and tar chunk headers, then run a separately budgeted official acceptance. Do not reuse authored profile assumptions.
3. Run the seven JDK-dependent integration cases on the agreed engine environment. No runtime/scanner rewrite is proposed here.
4. Agree complete OSV projection DTO, refresh policy, source redistribution terms and live CERT-FR capture scope. Current interfaces truthfully report unsupported/partial data.
5. Review the follow-up draft PR before integrating. Do not merge #7, this branch or main, and do not deploy.

The v2 [architecture contract](architecture/dependency-assessment-v2.md) describes exact DTOs and migration. Source fixtures, databases and full logs stay on D:; only bounded summaries and authored examples are committed.

## Delivery and current target check

Delivery documentation checkpoint: `ebc658f`. PR #8 targets `integration/r1-platform`; #7 remains open. The target advanced to `764681f8d097a2bddc634787e7544dc86f68aa8f` after the pinned checkpoint. A read-only `git merge-tree --write-tree HEAD origin/integration/r1-platform` completed with exit 0 and tree `0526a379e5ba5be80f0ce2aae7ebcf78b921eb07`. This is a conflict check only; the newer target was not merged or included in the recorded integration tests. Coordinate its contracts before integration.
