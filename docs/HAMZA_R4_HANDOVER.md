# Hamza R4 intelligence evidence handover

R4 is ready for independent review, not owner acceptance or operational adoption. Branch `hamza/r4-intelligence-evidence` is a separate clean worktree created from exact R3 delivery `91c1ff8373193f40175ac4b9e9f6f0b89305d97c`. PR #9, the R3 branch and original evidence were preserved. Target the R3 branch only; do not merge into the active platform or main.

## Implemented work packages

| Package | Files and behavior |
| --- | --- |
| H16 | `app/intelligence_coverage.py`: independently recomputed coverage/conflict companion bound to exact R3 receipt, component, inventory, scope, cutoff and available logical/physical identities. Missing data, unsupported cases, ambiguous aliases and contradictions remain explicit. |
| H17 | `app/intelligence_feed_preflight.py`: bounded local metadata and tiny archive validation with separate compressed/tar/member/declared aggregate domains. Official status remains blocked; no extraction, acquisition or catalog changes. |
| H18 | `app/intelligence_tool_evidence.py`: pure A3/A4 result contract with four fixed statuses, structured references, private-text-free summaries and mandatory human review. No agent runtime wiring or provider calls. |
| H19 | `app/intelligence_evidence_common.py`, `scripts/intelligence_r4.py`, `scripts/intelligence_r4_acceptance.py`: bounded snapshots/inputs, exclusive publication/recovery, standalone examples and reproducible acceptance. |

Implementation commits: b65c8f5 (H16), f4b7005 (H17), 35a6002 (H18), 8cccd6b (H19), f7ede1a (size/private-output guards), 108764a (archive-specific negative assertions). No existing R3 code, policy, tests or schemas were edited.

[Interface contract](architecture/intelligence-evidence-r4.md) describes schemas, budgets, guidance, exact field bindings and proof limits. [Acceptance](research/hamza-intelligence-r4/acceptance.json) contains environment, per-suite counts, executed vector mapping, 258 tested code-file hashes, log/source example hashes and measurements. [Delivery metadata](research/hamza-intelligence-r4/delivery.json) records base and source verification.

## Verification

Tested immutable revision: `108764aa5562cc23fd80438c9d083b21bb2a4ae0`. Every recorded code-file SHA-256 was independently matched against that exact Git blob; only delivery documentation was uncommitted during execution.

| Check | Executed result |
| --- | --- |
| Clean R3 baseline | 136 tests / 16 suites; 0 failures/errors/skips. |
| Final unchanged R3 suites | 136 tests / 16 suites; 0 failures/errors/skips. |
| New R4 suites | 59 tests / 4 suites; 0 failures/errors/skips. |
| Combined | **195 tests / 20 suites, zero failures/errors/skips.** |
| R4 vectors | C01–C16, F01–F19, T01–T18, U01–U06: all 59 mapped to successful tests. |
| Historical vectors | All 28 R2 and 24 R3 vectors rerun by the unchanged R3 runner. |

Actual log tails:

```text
Baseline:

----------------------------------------------------------------------
Ran 136 tests in 17.543s

OK
Final R3:

----------------------------------------------------------------------
Ran 136 tests in 18.884s

OK
Final R4:

----------------------------------------------------------------------
Ran 59 tests in 4.829s

OK
```

Source inventory and tests: four new application modules above, two standalone scripts, two authored fixture helpers and four R4 test suites. Full paths are in delivery.json. Original 136 test semantics remain intact. The new recovery tests exercise duplicate destination, interruption before publication, flush failure, special-file input rejection, public CLI reconstruction and absence of raw private markers in errors/summaries.

## Bounded measurements

| Authored entries | Elapsed seconds | R3 creation seconds | Sum of tool-output bytes | Process peak RSS bytes |
| --- | --- | --- | --- | --- |
| 1 | 0.077765 | 0.015508 | 2,895 | 39,075,840 |
| 10 | 1.027208 | 0.194581 | 28,650 | 39,075,840 |
| 100 | 6.511610 | 1.257484 | 286,500 | 39,075,840 |
| 1000 | 65.752211 | 12.618695 | 2,865,000 | 39,075,840 |

Each entry is actually built and independently verified. The experiment alternates two source scenarios (missing and conflicting), uses distinct authored component references, and binds outputs through a length-prefixed chain digest. Output size is the sum of individual tool receipts, not one oversized receipt. Remaining elapsed time includes input construction, both companion verifications, serialization and chain hashing. Peak RSS is the process high-water mark after tests, not isolated batch allocation. These are local fixture costs, not production throughput or 1,000 independent security cases.

## Reproduce offline

Use Python 3.12 with packaging==25.0, semantic-version==2.10.0 and packageurl-python==0.17.6. Set TMPDIR to an existing private mode-0700 POSIX directory and use a new private output directory:

```sh
python scripts/intelligence_r4_acceptance.py --output NEW_PRIVATE_DIRECTORY
```

No network or installer is invoked. Standalone example:

```sh
python scripts/intelligence_r4.py example --output NEW_PRIVATE_EXAMPLE_DIRECTORY
```

The example stores clearly authored input, original assessment, coverage and A3/A4 results for missing/conflicting cases, plus a two-member feed manifest and checked preflight result. Invented catalog/inventory identifiers are labeled declared fixture identities; no database or real admitted report was used. The library `scripts.intelligence_r4.authored_feed()` reproduces the tiny archive in memory for `preflight`/`verify_preflight`, without downloading or extracting anything. Outer receipt sha256 is its output digest; tool input_sha256 binds role and upstream/context digests.

All new storage is under D:\Downloads\Penguin. Worktree: workspaces\penguin-r4-intelligence. The private Linux test image and wrappers are under artifacts\intelligence-r4. R4 made no machine-wide configuration changes. Linked Windows worktree Git paths are adapted with process-local GIT_DIR/GIT_WORK_TREE only. The final run copied the existing three pinned packages and metadata byte-for-byte into private D:-backed ext4 storage to avoid Windows filesystem metadata overhead; no package was installed. Other inherited dependencies remain from the existing environment.

The first baseline's tests passed but its Git metadata step failed on Windows worktree paths; the verified baseline used corrected process-local paths. A later combined run passed its tests but correctly refused to publish into a Windows-mounted mode-0777 output directory. Those failure logs were preserved locally. Complete runs use private ext4 output and export only completed authored artifacts. Test fixture metadata was also made self-consistent so unsupported-member/trailing-byte vectors assert their intended archive-specific errors rather than an earlier digest mismatch. No failing log was edited.

## Limits and next integration decisions

- This is an isolated interface. The platform owner must design authenticated admission, reference resolution, tool orchestration and any receipt publication separately. R4 does not alter A3/A4 runtime, PR admission, serving storage, CI, frontend or deploy files.
- R3 policy and historical receipts stay unchanged. Store new companions alongside original receipts; there is no shared database migration. Local digest consistency is not remote source authentication or authorization. Hash-only scope references are not encryption.
- Source presence and no observed conflict are not exhaustive coverage or global safety. Selected nonmatch evidence is never a final verdict. Unsupported/incomplete/temporal context remains unknown/insufficient and human review is mandatory. No automatic priority, remediation or closure action exists.
- Official NVD checksum/member aggregation and actual official headers remain unresolved. R4 explicitly forbids their acquisition; zero official archives, private reports, paid/model/provider requests or production changes occurred. Existing accepted catalogs were not rebuilt.
- R4 was run on Linux/WSL. macOS and native Windows R4 acceptance are untested; the owner's independent R3/macOS results are not reused as R4 success. No current operational integration or live-source gate was run.
- Owner acceptance remains pending independent verification. Draft PR only; do not merge or deploy.

## Executed R4 vector mapping

| Vector | Successful executed test |
| --- | --- |
| C01 | `test_intelligence_r4_coverage.CoverageTest.test_C01_exact_match` |
| C02 | `test_intelligence_r4_coverage.CoverageTest.test_C02_missing_data` |
| C03 | `test_intelligence_r4_coverage.CoverageTest.test_C03_conflict` |
| C04 | `test_intelligence_r4_coverage.CoverageTest.test_C04_duplicate` |
| C05 | `test_intelligence_r4_coverage.CoverageTest.test_C05_permutation` |
| C06 | `test_intelligence_r4_coverage.CoverageTest.test_C06_truncation` |
| C07 | `test_intelligence_r4_coverage.CoverageTest.test_C07_cutoff_absent_and_future` |
| C08 | `test_intelligence_r4_coverage.CoverageTest.test_C08_tampered_digest` |
| C09 | `test_intelligence_r4_coverage.CoverageTest.test_C09_scope_mismatch` |
| C10 | `test_intelligence_r4_coverage.CoverageTest.test_C10_unsupported_range` |
| C11 | `test_intelligence_r4_coverage.CoverageTest.test_C11_missing_version_and_identity` |
| C12 | `test_intelligence_r4_coverage.CoverageTest.test_C12_ambiguous_aliases_and_nonmatch` |
| C13 | `test_intelligence_r4_coverage.CoverageTest.test_C13_private_payload_not_serialized` |
| C14 | `test_intelligence_r4_coverage.CoverageTest.test_C14_physical_inventory_and_policy_bound` |
| C15 | `test_intelligence_r4_coverage.CoverageTest.test_C15_budget_and_unexpected_input` |
| C16 | `test_intelligence_r4_coverage.CoverageTest.test_C16_unsupported_ecosystem` |
| F01 | `test_intelligence_r4_feed.FeedPreflightTest.test_F01_authored_domains` |
| F02 | `test_intelligence_r4_feed.FeedPreflightTest.test_F02_missing_member` |
| F03 | `test_intelligence_r4_feed.FeedPreflightTest.test_F03_reordered_or_duplicate` |
| F04 | `test_intelligence_r4_feed.FeedPreflightTest.test_F04_wrong_hash_domain` |
| F05 | `test_intelligence_r4_feed.FeedPreflightTest.test_F05_path_traversal` |
| F06 | `test_intelligence_r4_feed.FeedPreflightTest.test_F06_size_budget` |
| F07 | `test_intelligence_r4_feed.FeedPreflightTest.test_F07_invalid_metadata` |
| F08 | `test_intelligence_r4_feed.FeedPreflightTest.test_F08_incomplete_and_interrupted` |
| F09 | `test_intelligence_r4_feed.FeedPreflightTest.test_F09_official_unknown_stays_blocked` |
| F10 | `test_intelligence_r4_feed.FeedPreflightTest.test_F10_missing_headers` |
| F11 | `test_intelligence_r4_feed.FeedPreflightTest.test_F11_metadata_only_not_accepted` |
| F12 | `test_intelligence_r4_feed.FeedPreflightTest.test_F12_chunk_gap_overlap_total` |
| F13 | `test_intelligence_r4_feed.FeedPreflightTest.test_F13_manifest_tamper_verify` |
| F14 | `test_intelligence_r4_feed.FeedPreflightTest.test_F14_unsafe_archive_member_types` |
| F15 | `test_intelligence_r4_feed.FeedPreflightTest.test_F15_trailing_and_excessive_expansion` |
| F16 | `test_intelligence_r4_feed.FeedPreflightTest.test_F16_observed_member_digest_and_header` |
| F17 | `test_intelligence_r4_feed.FeedPreflightTest.test_F17_input_unchanged` |
| F18 | `test_intelligence_r4_feed.FeedPreflightTest.test_F18_no_caller_structure_aliasing` |
| F19 | `test_intelligence_r4_feed.FeedPreflightTest.test_F19_metadata_sizes_consistent_without_archive` |
| T01 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T01_candidate_review` |
| T02 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T02_conflicting_records` |
| T03 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T03_component_swap` |
| T04 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T04_revision_swap` |
| T05 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T05_cutoff_swap` |
| T06 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T06_catalog_swap` |
| T07 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T07_missing_fields` |
| T08 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T08_tampered_digests` |
| T09 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T09_stale_policy` |
| T10 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T10_ordering` |
| T11 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T11_truncation` |
| T12 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T12_missing_cutoff` |
| T13 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T13_receipt_replay` |
| T14 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T14_private_text_exposure` |
| T15 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T15_absence_not_safety` |
| T16 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T16_positive_plus_missing` |
| T17 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T17_nonmatch_not_global_clearance` |
| T18 | `test_intelligence_r4_tools.ToolEvidenceTest.test_T18_role_and_future_withdrawal` |
| U01 | `test_intelligence_r4_publication.PublicationTest.test_U01_no_accepted_overwrite` |
| U02 | `test_intelligence_r4_publication.PublicationTest.test_U02_interrupted_publication_and_retry` |
| U03 | `test_intelligence_r4_publication.PublicationTest.test_U03_failure_during_flush_preserves_previous` |
| U04 | `test_intelligence_r4_publication.PublicationTest.test_U04_special_files_and_input_budget` |
| U05 | `test_intelligence_r4_publication.PublicationTest.test_U05_public_cli_and_recompute` |
| U06 | `test_intelligence_r4_publication.PublicationTest.test_U06_authored_example_and_private_error` |

## Draft delivery

[Draft PR #10](https://github.com/Maaskk/penguin-code-governance/pull/10) opened under HamzaElhaddaji against `hamza/r3-intelligence-readiness` at exact base 91c1ff8. Documentation checkpoint d0a235f; tested implementation remains 108764a. PR #9 and its branch are unchanged. No merge, owner acceptance or deployment.
