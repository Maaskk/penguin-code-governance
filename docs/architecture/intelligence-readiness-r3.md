# Intelligence readiness R3 contract

This is an isolated local intelligence change from R2 delivery `36f3f6928d4c5c918ccad194d6f00ef8819dd6c7`. It does not change operational admission, shared catalogs, runtime, frontend or the platform-owned admitted-report bridge.

## Receipt policy and migration

The public assessment envelope remains `appsec.dependency-assessment.v2`, with policy `dependency-assessment-identity-time-v3`. This is a policy migration, not silent relabeling. Verification rejects v1 schema and any previous policy, including historical R2 v2 receipts. Preserve those receipts unchanged and recompute current-policy receipts from original exact inputs. Existing R1/R2 examples and evidence remain historical; current examples are generated into a new directory.

The additive optional `as_of` input is a strict timezone-aware timestamp. Its original spelling is included in both assessment and input digest, so an equivalent instant spelled differently still changes input identity. There is no implicit wall-clock input. Verification reconstructs from the exact cutoff, pins and source bytes.

Withdrawal semantics:
- Field absent: evaluate affected ranges normally.
- Field present with null, empty string, boolean, number, malformed calendar, naive timestamp or date-only: unknown, `invalid_withdrawal_date`.
- Valid withdrawal but no explicit cutoff: unknown, `withdrawal_as_of_required`.
- Withdrawal after cutoff: unknown, `withdrawal_after_as_of`.
- Valid withdrawal at/before cutoff: inactive record, with no remediation conclusion.

Timestamps use a bounded RFC3339-compatible subset: four-digit year, literal T, seconds, optional one to six fractional digits and Z or an explicit Ã‚Â±HH:MM offset. Unknown offset -00:00 and leap-second notation are unsupported. Calendar/offset validity is checked. No global current-time comparison is made.

Advisory group keys are typed tuples serialized as compact canonical JSON arrays: `["cve",id]`, `["osv",id]`, or `["source",source,id]`. Only an exact CVE identifier or one unambiguous active OSV CVE alias can join a CVE group. Proof method, source and source-record digest remain attached; records carrying a withdrawal field cannot introduce alias proof. The key namespace is independent of display labels and separators in user input. For example, `["source","vendor:a","b"]` differs from `["source","vendor","a:b"]`, and from an OSV key.

Group order, identity and status are deterministic across source permutations. Member indices point into the caller's input presentation order; complete receipts intentionally bind that order and are not permutation-identical. Multiple-CVE aliases and malformed alias shapes do not prove identity. Positive evidence in an unrelated group remains visible, alongside all unknown/conflict counts and review requirements.

## Verified local snapshot boundary

`VerifiedDatabase` accepts a reviewed lower `max_bytes` up to a fixed 16 GiB ceiling. It lstat-checks the source regular-file entry and size before opening/hashing, rejects sparse allocation on POSIX when st_blocks is available, and checks SQLite header bytes before hashing. O_NOFOLLOW and O_NONBLOCK are used where available, with descriptor fingerprint rechecking afterward. Symlink leaves and special snapshot files are rejected before opening them.

Every -wal, -shm or -journal entry is rejected using lstat, including dangling links, directories and FIFOs. Checks occur before open, after the initial digest, immediately before and after connect, before the first query, and at clean exit before/after the second digest. The normal path hashes the whole file twice per bounded batch, not per component. Timing is recorded separately from lookup latency in `hash_pass_seconds`. Exceptions close connection and descriptor, including failures in validation.

Important boundary: the hashing descriptor and SQLite path are separate opens. This implementation does not claim descriptor-bound SQLite reads. It detects controlled before-connect replacement, path/inode/stat changes, sidecar appearance and mutation at batch boundaries on trusted immutable storage. It does not defeat a privileged filesystem capable of switching files and restoring identity between checks. No hardlink/private-copy claim is made. Linux uses available no-follow/nonblocking flags; Windows/macOS use the same path/descriptor comparison with their available flags. Unavailable kernel guarantees are not inferred. Windows fingerprinting uses device, inode, size and mtime; it excludes ctime because Python path and descriptor results can report different creation/change semantics. POSIX additionally checks ctime. Native Windows checks cover normal reads, two hashes, sidecar directory rejection, wrong digest and cleanup; macOS is untested. Do not use a writable serving catalog or a hostile network filesystem.

## Independently retained OSV input

`app.osv_retained` is a standalone adapter, not a shared schema migration:

```python
envelope = retain(original_bytes, source="osv:authored",
                  record_id="x_AUTHORED", captured_at=None)
row = assessment_row(envelope)
```

Envelope `appsec.osv-retained.v1` contains exact source/ID, format, captured_at (or explicit null), completeness `exact_retained_record`, raw_sha256, base64 original bytes, full decoded projection and limitations. Maximum raw input is 1 MiB, envelope 4 MiB; duplicate fields, nonfinite JSON, truncated JSON, missing affected list and ID mismatch are rejected. Projection preserves affected entries/ranges/versions, aliases, withdrawal and all other original fields. Completeness means byte retention, not semantic validity or comprehensive advisory coverage.

Validation decodes retained bytes and independently reconstructs the entire envelope, comparing projection and digest exactly. A projection-only edit cannot retain a valid original digest. Source identity and capture time are local assertions: changing those can produce a different valid local envelope, but changes its digest and assessment. This is not remote source authentication or a signature. Semantic malformed data, contradictory PURL, Maven and Git ranges remain unknown in the existing evaluator.

CLI requests can use `retained_osv=[envelope,...]` (maximum 100) instead of records/selectors, alongside existing component/inventory/admitted-report inputs. Each envelope is verified before conversion; catalog selection and raw records cannot be mixed with this field. Old lossy OSV catalog rows without retention evidence remain unknown. No accepted catalog is rebuilt or marked complete. Proposed future platform integration should store this envelope separately with its original capture identity, retaining old snapshots unchanged; only its owner may migrate deployed DTOs.

## Archive and official source boundary

Authored archive import rejects unsafe/duplicate normalized member paths, nonregular members, missing end markers and nonzero trailing expanded bytes. Chunk start/count/total/version must be consistent and complete. Member/expanded/compressed budgets, exclusive destination, interrupted replay and prior snapshot preservation remain enforced. Nothing is extracted to an arbitrary filesystem path.

An authored fixture independently records compressed-stream SHA, expanded-tar SHA and member SHA as three distinct domains. Only the explicitly selected fixture domain is accepted; this says nothing about official multi-member aggregation.

Official documentation review on 2026-12-10:
- [NVD data feeds](https://nvd.nist.gov/vuln/data-feeds) describes META digest and size in terms of the uncompressed feed.
- [NIST technical update](https://www.nist.gov/itl/nvd) describes CPE/MATCH chunking and tar.gz packaging.

These establish packaging and generic uncompressed semantics, but do not establish the exact tar-versus-member aggregation rule for the observed CPE/MATCH metadata or independently validate current chunk headers. The current official import remains blocked by default; no archive is downloaded. Missing evidence: an explicit official rule for multi-member hashing, or a separately authorized bounded official capture with independently checked archive/member digests and headers. Third-party implementations and filenames are not authority for that decision. Fresh archive consent is still required; a fixture-mode profile cannot unlock fixed official URLs.

## Preview bridge feedback

Read-only review used exact preview `76e5cbd3e95d17bf9fe41a012cded6a3b52be2f2` and platform checkpoint `c64501d07b2aad93b75bf2ede343d94966440107`. `benchmark.admitted_intelligence` binds admitted ordinary report, exact scanner candidate links, equal installed version, exact advisory selectors and sealed physical/logical catalog identity. Its source was not changed or executed against a private report.

The existing prepare_inputs/assess/verify calls and original inventory binding remain compatible. The changed policy requires recomputing receipts, new structured group IDs must not be parsed as display strings, and withdrawal evaluation will be unknown unless the platform supplies a bound explicit cutoff. Using a captured immutable report/source time needs an explicit platform decision. Existing lossy OSV catalog rows stay unknown; adopting retained envelopes needs a platform-owned staged integration.

The preview validator deliberately pins 25 R2 blobs and a single additive parent. An R3 candidate will fail those historical source checks by design. The platform owner must create a new reviewed preview with updated blob inventory, add retained/time vectors, and run its admitted-report tests independently. A clean Git conflict check is not that acceptance. No operational gate, private scan, deployment or release approval is claimed here.

## Publication after batch validation

Consumers must treat values produced inside an open CatalogBatch as provisional until its clean exit has validated the final digest and sidecar state. The local assessment CLI buffers catalog rows and creates its receipt after the context closes. The reviewed platform preview creates component files inside the batch; its owner should confirm they remain untrusted staged artifacts unless the final batch/preview receipt succeeds. Failure cleanup closes handles but does not certify or publish partial output. No platform bridge edits were made here.
