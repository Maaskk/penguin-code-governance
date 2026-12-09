# Dependency intelligence v2 integration contract

This local decision-support interface is implemented on `hamza/r2-intelligence-quality`. It does not install a server route, admit an operational report, change scanner observations or authorize release. The reviewed integration checkpoint is `dbfc12abf303714be09aee26791c12b0f40b4a5a`. See [R2 handover](../HAMZA_R2_HANDOVER.md).

## Inputs and admission boundary

`python -m app.intelligence_cli assess --input request.json --output new-receipt.json` accepts the previous standalone component shape or an inventory plus explicit `inventory_context={repository,revision}`. Prefer `admitted_report={repo,commit,dependency_inventory,...}` for an existing report: the adapter derives its canonical digest and checks repository, revision and inventory hash against scope. It does not authenticate that wrapper; the operational caller must provide the actual report already authorized and admitted by the service.

Scope has exactly `repository,revision,inventory_sha256,component_ref`. Revision is a 40/64-character lowercase hexadecimal commit identity. Inventory digest is canonical sorted JSON SHA-256, not the report file's bytes. The source reference must select exactly one inventory component. Original inventory observations and candidate links remain unchanged.

Use either explicit `records` or `--catalog PATH` with `selectors=[{kind,id,source}]`, never both. Explicit rows have `source,id,record` and optional `kind,format,provenance`. Supported formats are `osv,nvd,unsupported`; original source is preserved. Legacy source strings exactly `osv` or `nvd` imply their format. Other source strings need an explicit supported format, which remains a local assertion, not authenticated source provenance. Malformed or unavailable projections return unknown. The current shared catalog's OSV projection lacks an explicit complete-retention marker, so the adapter intentionally returns unknown for those rows. Do not mark an old projection complete retroactively.

A catalog batch reads through one pinned immutable SQLite transaction. It records the actual physical SHA-256, verifies logical snapshot identity and hashes the pinned descriptor before and after the bounded batch. Symlinks, WAL headers and journal/WAL/SHM sidecars are rejected. Inode/stat and path identity changes fail the batch. Published files must be immutable on a trusted local filesystem. This is not a defense against a privileged hostile filesystem restoring arbitrary bytes and metadata. Do not serve a writable WAL database as a snapshot.

## Receipt and compatibility

Envelope: `{sha256,assessment}`, canonical JSON digest of assessment. Assessment schema is `appsec.dependency-assessment.v2`, policy `dependency-assessment-identity-v2`. It binds scope, logical catalog identity, optional physical digest, optional admitted-report digest, original component identity, mapping/environment input, input digest, source-record digests, library versions, advisory results/traces, identity groups and component counts.

`python -m app.intelligence_cli verify --input request.json --receipt receipt.json [--catalog PATH]` independently recomputes and compares the entire envelope. It returns exit 0 for an exact match, 1 for a mismatched receipt and 2 for invalid input. v1 receipts are explicitly rejected, including formerly accepted unrelated-advisory aggregation; retain them as historical evidence and recompute v2 from original inputs. There is no silent v1 relabeling or server migration.

An OSV record joins an NVD CVE only when one unambiguous active CVE alias matches the selected NVD identity. Multiple-CVE aliases remain separate. Conflicting content for the same source/ID is rejected. Contradictions are evaluated within each proven group. A positive group remains visible even when other groups are unknown/conflicting; use `component_summary` and `advisory_groups`, not aggregate alone, in any future UI.

All receipts keep `review_required=true`, `source_assertions_not_independently_verified=true` and explicit limitations. A range match is not exploitability, confirmation, remediation or a human decision.

## Mapping and environment

NVD application matching requires all mapping fields:

```json
{
  "status": "reviewed",
  "authority": "named local reviewer",
  "evidence_ref": "review/evidence-reference",
  "component_ref": "exact inventory source reference",
  "repository": "owner/repo",
  "revision": "exact commit from scope",
  "purl": "pkg:npm/example@1.2.0",
  "target_cpe": "cpe:2.3:a:vendor:example:1.2.0:*:*:*:*:*:*:*",
  "comparator": "semver"
}
```

The PURL, CPE version, component and scope must correspond. Mapping is a local reviewed attestation, not a verified external certificate. Environment has exactly `repository,revision,complete,evidence_ref,platforms`, with each platform containing `cpe,comparator,evidence_ref`. Each platform declares its own ordering; application SemVer is never inherited by an OS version. An observed incomplete list cannot prove absence. Only an explicitly complete scoped list can exclude an unmatched platform, and only within the supported branch semantics.

NVD evaluation supports bounded AND/OR/negation, vulnerable targets and contextual platforms with branch traces. Limits: 100 configurations, 256 nodes, 2,048 leaves, depth 12, 100 environment platforms. Unsupported/malformed logic is unknown.

OSV supports npm SemVer and PyPI PEP 440 ECOSYSTEM/SEMVER ranges as applicable, including exclusive fixed/limit boundaries, inclusive last_affected and complete explicit versions. Touching exclusive intervals are valid; touching an inclusive endpoint is an overlap and remains unknown. Advisory package PURLs are versionless and must match ecosystem/name. Git ranges, Maven, general CPE wildcard matching and universal version ordering are unsupported. Exact escaped CPE literals normalize equivalent spellings; ANY and NA remain distinct. No full NIST conformance claim is made.

## Source and resource contracts

ResourceProfile is explicit and bounded: compressed <=2 GiB/source; expanded <=16 GiB/source; record <=16 MiB; records <=20 million/source; transaction <=1,000 rows; deadline <=3,600 seconds; reserve between 512 MiB and 64 GiB. Defaults are a smaller fixture profile. Disk preflight includes compressed input, four times expanded size, retained previous snapshot and reserve. Actual indexes and files still require operational monitoring.

`cpe-probe --directory NEW` reads only two fixed official META endpoints, never archives. Official mode defaults to unverified checksum domain. A reviewed evidence reference is required before asserting a verified official domain; that reference is an operator attestation. Full archives additionally require explicit consent and `--allow-full-download`. Current official META SHA/size domain and tar chunk headers remain unverified. Fixture success is not permission to apply fixture hash semantics to official feeds.

`certfr-refresh` consumes bounded local index/detail captures into a new immutable directory, retaining exact raw hashes, previous manifest identity, modified-record cache behavior and source relations. It does not download official details, assess dependency applicability or close findings. Incomplete, stale, invalid, future and timezone-unknown captures remain explicit. Removal from an index is not remediation.
