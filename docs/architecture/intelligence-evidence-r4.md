# R4 offline intelligence evidence interfaces

Additive companions to R3 delivery `91c1ff8373193f40175ac4b9e9f6f0b89305d97c`. No R3 schema/policy, source semantics, runtime, deployed API or review storage changes. No agent/provider/network calls.

## Caller boundary and binding

Callers supply prepared R3 assessment inputs plus the original `{sha256,assessment}` receipt. Use existing `prepare_inputs` for an inventory/admitted wrapper or retained OSV envelope; perform any authorized catalog selection before this interface. Selectors and unprepared reports are not new R3 fields. R4 does not open a serving catalog, authenticate a caller or admit an operational report.

Prepared fields are exactly the existing component, records, scope, snapshot and optional target_cpe, environment, comparator, mapping, catalog_database_sha256, admitted_report_sha256 and as_of. R4 snapshots bounded JSON values, invokes the unchanged public R3 verifier, rejects stale policies or mismatched digests, and preserves the exact R3 assessment digest. R3 remains authoritative for identity groups, range evaluation and duplicate rejection.

Bindings carry SHA-256 of canonical component, scope, repository, revision and component reference, plus exact inventory/logical/optional physical catalog/admitted-report digests, explicit cutoff and original R3 input digest. Missing physical identity is explicit null; no database digest is fabricated. Hash-only scope avoids copying private names/paths into tool output. Resolving those references requires the caller's original authorized context.

Maximum prepared input is 8 MiB; R3 receipt is 4 MiB and retains its existing 100-record/4-MiB record limit. Companion outputs are bounded at 1 MiB. Source-record evidence IDs are structured namespace/source-ID/content-digest references. The source and advisory identifier strings are separately hashed, not concatenated into an ambiguous display key.

## H16 coverage companion

`build_coverage(inputs, r3_receipt)` returns `{sha256,evidence}` with schema `appsec.intelligence-coverage.v1`, policy `selected-source-coverage-v1`. `verify_coverage` independently reconstructs the whole companion.

Three channels remain separate:
1. Availability: selected record present, exact selected record missing (the existing missing_from_snapshot marker), or no selected evidence observed. This is not network availability, agent health or exhaustive source coverage.
2. Evidence: unchanged R3 affected-range match, evaluated nonmatch, unknown or inactive status, with bounded derived category codes for missing identity/version, unsupported ecosystem/range, ambiguous aliases, incomplete projection and temporal limits.
3. Agreement: contradictions only inside R3's already-established identity groups. Independent advisories with different results do not become a conflict.

Positive evidence remains referenced alongside missing/unknown/conflicting evidence. A nonmatch concerns selected source/version evidence only. Absence never becomes safety. Withdrawn records and missing/future cutoffs preserve R3's conservative semantics; R4 does not introduce a clock or new applicability rule.

Exact duplicate records are deduplicated by R3; contradictory same-source identities are rejected. Record/group sets are sorted deterministically. Permuting inputs preserves normalized evidence sets but changes the exact order-bound R3 receipt/input digest and consequently the whole companion. Receipt replay across that permutation is intentionally invalid.

Arbitrary source provenance, raw records, free-form reason text and identity proofs are bound by digest, not copied into the summary. This is consistency evidence, not remote authentication.

## H17 offline feed preflight

`preflight(manifest, archive_bytes=None)` and `verify_preflight` accept local metadata/optional bounded bytes only. There is no URL argument, downloader or extraction to disk.

Manifest `appsec.feed-manifest.v1` contains source_mode, a fixed source_id, complete state, separate compressed and expanded_tar {bytes,sha256}, ordered members and an explicit aggregate. Each member has safe relative normalized JSON name, zero-based index, byte count, SHA-256 and either explicit NVD-style chunk header or null.

Budgets: 128 KiB manifest, 1 MiB compressed input, 4 MiB expanded tar, 1 MiB/member, 64 members and 1,000 records/chunk. Booleans cannot masquerade as integers. Member byte totals and aggregate sizes must be consistent with the declared expanded size. Headers require version 2.0, contiguous startIndex, exact resultsPerPage, consistent totalResults and complete coverage when claimed complete. Duplicate/reordered members, traversal, unsafe types, malformed JSON/metadata, expansion overflow, incomplete end markers and nonzero trailing tar bytes are rejected.

Authored aggregate domains are explicitly `expanded_tar` or `ordered_members` (concatenated raw members in archive order, with no separator). Compressed bytes and every member have separate digests. Unknown domain is explicit and blocked. Metadata-only checks, absent declared/observed headers and incomplete manifests cannot yield fixture acceptance. A fully checked authored fixture returns `authored_fixture_verified`.

Official mode always returns blocked in this version, even if a caller asserts a known fixture domain. No local manifest assertion establishes official semantics or authenticates its source. Accepted catalogs remain untouched.

References already reviewed in R3:
- [NVD feeds](https://nvd.nist.gov/vuln/data-feeds): generic uncompressed META values.
- [NIST technical updates](https://www.nist.gov/itl/nvd): CPE/MATCH chunked tar.gz packaging.

Unanswered: for the official multi-member archives, does META hash/size describe the expanded tar stream or a member aggregate, with what ordering/separator rule, and which exact chunk headers apply? R4 neither downloads those archives nor substitutes authored fixtures as official proof.

## H18 A3/A4 tool evidence

`build_tool_evidence(inputs, r3_receipt, coverage_receipt, role="A3"|"A4")` independently validates both upstream receipts. `verify_tool_evidence` recomputes the entire result. Schema `appsec.intelligence-tool-evidence.v1`, policy `agent-evidence-guidance-v1`, tool version 1.

Statuses:
- `not_assessed`: no selected records or exact identity/version unavailable.
- `insufficient_evidence`: missing/unknown/inactive evidence, unsupported or ambiguous source context, or no explicit cutoff.
- `conflict`: an established identity group contains conflicting source evidence.
- `candidate_review`: supported selected evidence can be reviewed, without a final security verdict.

Guidance consists only of fixed codes: inspect conflicts, resolve missing/temporal evidence, retain independent positive evidence, review selected affected/nonmatch evidence and request human review. There is no free-form source text, automatic priority escalation, remediation assertion or final adjudication. Role, policy, cutoff, catalog/scope bindings, input digest and upstream evidence references are all bound. Replay is valid only for identical context and role.

The output is a pure future tool contract, not evidence that an A3/A4 agent ran. The platform owner must design authenticated admission/reference resolution and orchestration separately. No runtime import or deployed integration is provided.

## CLI, publication and recovery

`python scripts/intelligence_r4.py` provides coverage/verify-coverage, tool/verify-tool, feed/verify-feed and an authored example command. Local inputs are bounded regular files with no-follow/nonblocking flags where available; duplicate fields and nonfinite JSON fail closed. Errors use fixed output codes and do not echo local paths or raw evidence.

New evidence is staged as a private temporary file, flushed, then exclusively linked to a new destination. Existing destination entries are never overwritten. A failed write/link removes only the new staging file; the previous accepted evidence remains unchanged. This is local exclusive publication, not a serving database transaction, signed attestation or power-loss durability guarantee. POSIX parent directories must be private; Windows ACL equivalence is not asserted.

Use a real private POSIX filesystem for TMPDIR and output. On this host those are inside a disposable ext4 image stored on D:. Windows-mounted directories reporting mode 0777 deliberately fail the output guard. Host configuration is not changed.

## Reproduction and measurement limits

`python scripts/intelligence_r4_acceptance.py --output NEW_PRIVATE_DIRECTORY` runs the unchanged 136-test/16-suite R3 runner, all R4 suites, authored examples and 1/10/100/1000-entry measurements. Existing R3 code and tests are checked unchanged against the exact base. No installer or network access is used.

Measurements use distinct authored component references and alternate missing/conflicting two-source inputs. They measure actual construction and independent recomputation, elapsed time and serialized tool-output bytes, with a length-prefixed output-chain hash. R3 creation time is separated; remaining time includes input preparation, coverage/tool validation, serialization and chain calculation. Process RSS is a high-water mark after tests, not isolated per-batch allocation. These are two authored scenario templates, not 1,000 independent security cases or production throughput.

No active platform, live source, private report, full feed, operational agent, release or exploitability acceptance is claimed. R4/macOS and native Windows behavior must be checked independently; prior R3 platform results are not reused as R4 validation.
