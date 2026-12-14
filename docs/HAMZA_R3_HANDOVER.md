# Hamza intelligence R3 handover · 2026-12-10

R3 is an isolated backend/intelligence follow-up from exact R2 delivery `36f3f6928d4c5c918ccad194d6f00ef8819dd6c7`, on `hamza/r3-intelligence-readiness`. R1/R2 branches, PRs #7/#8, historical evidence and authored examples are preserved. No merge, private report, model, paid service, release or deployment was performed.

## Scope and implementation

| Work package | Result |
| --- | --- |
| H12 / R3-01 | Collision-safe typed advisory keys, deterministic group identity/status ordering, retained source/proof metadata and public-boundary permutation/duplicate/alias regressions. |
| H12 / R3-02 | Strict withdrawal timestamp states and explicit digest-bound `as_of`; future or absent temporal context remains unknown. New policy `dependency-assessment-identity-time-v3` explicitly rejects old-policy verification. |
| H13 / R3-03 | lstat rejection of all sidecar entries and special snapshot leaves, finite 16 GiB ceiling, sparse/invalid-header checks before hashing, controlled swap/mutation checks and failure cleanup. Exactly two whole-file hashes on the normal batch path. |
| H14 / R3-04 | Standalone `appsec.osv-retained.v1` envelope retains bounded original bytes and independently recomputes full projection. CLI verifies `retained_osv` inputs. Old shared projections are not upgraded or migrated. |
| H15 | One offline acceptance command, per-suite counts, previous/new vector mappings, authored source receipts, scale/recovery and separate full-file hash timings. Official full archive acceptance remains blocked. |

[Architecture and migration contract](architecture/intelligence-readiness-r3.md) gives exact supported semantics, bounds, failure modes and preview feedback. [Machine acceptance](research/hamza-intelligence-r3/acceptance.json) contains immutable tested commit, per-file hashes, environment, source input/log digests and executed vector mapping. The complete passing log is retained beside it. No raw source archive or database is committed.

## Compatibility and review notes

The public assessment schema stays v2, but its policy changes. Preserve historical receipts and recompute from original inputs rather than relabeling them. Group IDs are canonical typed arrays, not display strings. Source order still determines evidence member positions; only group identity/status sets and group ordering are permutation-stable. Withdrawal inactivity now requires a bound cutoff. No implicit system clock affects verification.

Two historical test contracts were updated intentionally: the date-only withdrawal case now uses a valid aware timestamp and explicit cutoff, and the withdrawn-alias test supplies its cutoff. The original 99-test R2 baseline was rerun before edits and retained separately. All original test methods remain in the final suite; none was removed or hidden.

New source completeness is exact retention of one bounded record, not proof of remote authenticity, semantic validity or global coverage. Source/capture provenance remains a local assertion. Missing or truncated affected data is rejected; malformed nested fields and unsupported ecosystems/ranges remain conservative unknown during assessment. A changed projection cannot retain the original content digest. Raw byte identity and canonical projection identity are distinct and recorded.

SQLite still opens a path after a separate descriptor is hashed. There is no descriptor-bound-read claim or private-copy/hardlink shortcut. Trusted immutable local storage is required, with explicit path/descriptor checks around use. Privileged swaps that restore identity between checks are outside the guarantee. Sparse allocation checks use POSIX st_blocks when available; Windows lacks that allocation assertion and retains the finite size bound. Linux was exercised with dangling links/FIFOs; portable read-only/hash/cleanup cases were also exercised natively on Windows. macOS was not tested.

## Storage and environment

All new checkout/environment/cache/test artifacts and the checksum-verified handoff extraction are under `D:\Downloads\Penguin`. The checkout remains at `workspaces\penguin-r2-intelligence` for continuity; its active branch is R3. Existing data on C: was not moved/deleted.

Linux tests use private temporary directories in a disposable 2 GiB ext4 image stored under the R3 artifacts on D:. This is necessary for real Linux sidecar symlink/FIFO fixtures and mode 0700; direct Windows-mounted temporary storage cannot support those cases reliably. Runs use the ordinary Linux user; root is used only to mount/unmount the disposable image.

C: became too full for WSL's default swap creation. No distributions were running. A previously absent `C:\Users\elhad\.wslconfig` was created with only a `[wsl2]` swapFile setting pointing to `D:\Downloads\Penguin\cache\wsl-swap.vhdx`, following [Microsoft's documented setting](https://learn.microsoft.com/en-us/windows/wsl/wsl-config). It is a host storage setting, not part of the product; all other WSL defaults are retained.

## Reproduction

Install only the existing pinned requirements into the agreed Python environment. On Linux, set TMPDIR to an existing private mode-0700 directory, then run:

```sh
python scripts/intelligence_readiness.py --output /new/acceptance-directory
```

This command performs no network requests or package installation. It runs the original intelligence suite plus R3 regressions, verifies all 28 previous and 24 new vector mappings, measures authored 1k/10k/100k imports and recovery, runs the admitted-wrapper inventory example, independently reconstructs an OSV retained envelope, and records distinct authored compressed/tar/member hash domains. Output destinations must not already exist.

On this Windows host, the local root mount wrapper is `D:\Downloads\Penguin\artifacts\intelligence-r3\run-private.sh`. It invokes the same command as a non-root user and always unmounts on exit. The wrapper and ext4 image are local test infrastructure, not a product service.

Native portable check:

```sh
python -m unittest discover -s tests -p test_intelligence_r3_native.py -v
```

No current operational suite or live scanner gate was run in R3. Historical R2 integration counts are not reused as R3 integration success. JDK-dependent operational cases still need the platform environment; no skips in the dedicated intelligence suite are hidden by that distinction.

## Official source decision and remaining work

Official NVD documentation establishes chunked CPE/MATCH tar.gz packaging and describes generic uncompressed META values. It does not resolve the exact tar-versus-member aggregation rule for the observed multi-member feeds. Distinct authored hashes prove our fixture domain checks only; they do not establish official semantics. No fresh large-archive consent was provided, and zero official archives were downloaded.

Before official acceptance: obtain explicit consent, establish authoritative multi-member checksum interpretation, independently observe actual chunk headers and run a bounded importer acceptance. No 2.5 GB accepted catalog was changed or rebuilt. No live OSV or CERT-FR capture acceptance is claimed.

Read-only platform bridge review used preview `76e5cbd3e95d17bf9fe41a012cded6a3b52be2f2`. Exact admitted-report/candidate-selector/sealed-catalog binding remains untouched. The owner must review cutoff selection, policy/group-ID migration and retained-envelope admission. The preview's hard-pinned R2 blob validator must deliberately reject changed R3 blobs until a new reviewed candidate is prepared. A new platform-owned preview and independent admitted-report tests are required before operational adoption.

The handoff platform checkpoint is `c64501d07b2aad93b75bf2ede343d94966440107`. A read-only merge-tree check at implementation `0a65d13` returned exit 0, tree `790fd59449a2dde74f7bc9e9f1f57c7e1b2aacbf`. The fetched integration branch had advanced to `161f11c`; it was not merged or represented as tested. Coordinate against the desired current integration parent before adoption.

A further platform review point: component files created inside an open catalog batch must stay provisional until the final context validation and preview receipt succeed. The local CLI publishes only after clean batch exit. Confirm partial preview output cannot be admitted after an exit-validation failure; this feedback does not change the platform bridge.

## Executed R3 acceptance receipt

Tested implementation: `6edf0c059babb3ae02a66d3c68847f92b7d746e4`. Linux: **136 tests across 16 suites, zero failures/errors/skips**, 18.807 s. All 28 previous and 24 new vectors passed. Native Windows: **2 portable tests passed**, 0.295 s. Every tested code-file digest was independently matched to the immutable implementation commit; the dirty-worktree flag refers only to delivery documentation.

| Authored rows | Import s | Rows/s | Peak RSS bytes | Whole-file hash pass s | Query p50/p95 ms |
| --- | --- | --- | --- | --- | --- |
| 1,000 | 0.835 | 1198.8 | 29,159,424 | 0.0070 / 0.0054 | 0.0038 / 0.2994 |
| 10,000 | 3.936 | 2540.7 | 31,322,112 | 0.0356 / 0.0346 | 0.1828 / 0.3822 |
| 100,000 | 41.954 | 2383.6 | 31,461,376 | 0.3666 / 0.3535 | 0.3846 / 0.7237 |

Measurements use authored data on this D:-backed local host, with 500 seeded warm indexed queries per scale. Both full-file hashes are separate from query latency. Import/recovery timings and peak memory are local observations, not official-scale throughput. Complete batch time, query plans, source digests and storage costs are in acceptance.json.

Retained source example: 105 raw bytes -> 651 canonical envelope bytes (base64 plus exact projection/provenance). This measures one authored record, not bulk storage.

The interrupted final attempt and its empty exclusive output directory were preserved; the successful complete command used a new delivery-acceptance directory. Earlier Windows-mounted symlink/FIFO attempts were not counted as passing evidence. Native fixture setup initially left its SQLite creation connection open; it was corrected to close explicitly, then exposed and verified the Windows ctime fallback fix.

| R3 vector | Executed successful test |
| --- | --- |
| I01 | `test_intelligence_r3.IdentityRegression.test_I01_separator_collision` |
| I02 | `test_intelligence_r3.IdentityRegression.test_I02_namespace_collision` |
| I03 | `test_intelligence_r3.IdentityRegression.test_I03_permutation` |
| I04 | `test_intelligence_r3.IdentityRegression.test_I04_conflicting_duplicate` |
| I05 | `test_intelligence_r3.IdentityRegression.test_I05_multiple_aliases` |
| W01 | `test_intelligence_r3.WithdrawalRegression.test_W01_absent` |
| W02 | `test_intelligence_r3.WithdrawalRegression.test_W02_falsey` |
| W03 | `test_intelligence_r3.WithdrawalRegression.test_W03_naive` |
| W04 | `test_intelligence_r3.WithdrawalRegression.test_W04_aware` |
| W05 | `test_intelligence_r3.WithdrawalRegression.test_W05_future` |
| S01 | `test_intelligence_r3.SnapshotRegression.test_S01_dangling_sidecar` |
| S02 | `test_intelligence_r3.SnapshotRegression.test_S02_sidecar_entries` |
| S03 | `test_intelligence_r3.SnapshotRegression.test_S03_sidecar_at_exit` |
| S04 | `test_intelligence_r3.SnapshotRegression.test_S04_swap_before_connect` |
| S05 | `test_intelligence_r3.SnapshotRegression.test_S05_sparse_budget_before_hash` |
| S06 | `test_intelligence_r3.SnapshotRegression.test_S06_cleanup` |
| P01 | `test_intelligence_r3_sources.ProjectionRegression.test_P01_legacy_projection_unknown` |
| P02 | `test_intelligence_r3_sources.ProjectionRegression.test_P02_raw_npm_pypi` |
| P03 | `test_intelligence_r3_sources.ProjectionRegression.test_P03_tamper` |
| P04 | `test_intelligence_r3_sources.ProjectionRegression.test_P04_unsupported` |
| F01 | `test_intelligence_r3_sources.FeedRegression.test_F01_hash_domains` |
| F02 | `test_intelligence_r3_sources.FeedRegression.test_F02_unsafe_and_duplicate_preserve_prior` |
| F03 | `test_intelligence_r3_sources.FeedRegression.test_F03_sequence_and_resume` |
| F04 | `test_intelligence_r3_sources.FeedRegression.test_F04_no_archive_consent` |

## Draft review delivery

[Draft PR #9](https://github.com/Maaskk/penguin-code-governance/pull/9) is open under HamzaElhaddaji into integration/r1-platform. Documentation delivery checkpoint: de8261a; tested implementation remains 6edf0c0. A read-only merge-tree check between de8261a and current PR base 161f11cf6fe2d563e15173b609c372c4b59d0a03 completed without conflicts (exit 0, tree 3f4208a2b23146d1d57650758fc7bd9f72169abd). This did not merge or execute the current platform. PRs #7/#8 remain open; no deployment or release approval.
