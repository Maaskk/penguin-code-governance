# Hamza intelligence engineering handover

Implementation checkpoint d92d5470c266345cf978f83f3b6bf0454fcffab5. Branch hamza/r1-intelligence starts from accepted cfe7e5db8e70875281c81cd3b5de4b7a75debf6a. Later commits record acceptance and documentation.

## Environment and provenance

Windows host with 8 logical CPUs and approximately 1.1 GB free disk at preflight. The repeatable acceptance used Ubuntu Python 3.12.3, SQLite 3.45.1 and pinned packaging 25.0, semantic-version 2.10.0 and packageurl-python 0.17.6. The accepted large private catalog was not available in the isolated checkout. Tests built authored catalogs and dependency inventories locally.

The original R2 branch and its uncommitted frontend work were preserved in their original checkout. This branch changes intelligence modules, dedicated tests, a dependency file and acceptance scripts. Shared scanner, server, operational, CI and export code is unchanged.

## Package status

| Package | Observed result | Status |
| --- | --- | --- |
| H0 | Inspected catalog, bulk reader, inventory schema, coordination docs and resource limits. Existing bulk suite passed 4 tests. | Verified local baseline |
| H1 | Bounded gzip/tar chunk import, hash checks, transaction replay, lock, normalized indexes, exact lookup and exclusive publication. | Offline verified, official full feed blocked |
| H2 | Typed PURL identity, PEP 440/SemVer, supported OSV events, conservative CPE/NVD evaluation, branch isolation and conflict evidence. | Verified documented subset |
| H3 | Separate assessment envelope, deterministic recomputation, inventory and catalog adapters, CLI and consolidated runner. | Offline verified |
| H4 | Source identity/version guards, duplicates and orphan counts, prior snapshot preservation, indexed query plans and measured latency. | Partial, age policy and large-catalog measurements pending |
| H5 | Remaining source coverage and incremental ecosystem refresh. | Deferred behind full source acceptance |

## Actual acceptance

The exact command was:

```sh
PYTHONPATH=.venv-intelligence:../penguin-code-governance/.venv/linux python3 scripts/product_intelligence.py --output intelligence-output/final
```

The relative dependency paths describe this development environment. Other engineers should install requirements-intelligence.txt into their own environment and run bash scripts/product_intelligence.sh --output intelligence-output/new-run.

Final acceptance ran 53 tests, zero failures, errors or skips, exit 0. Committed tests.log and acceptance.json under docs/research/hamza-intelligence retain the observed output and source hashes. The 1,000-row authored dictionary and one match record produced a 630,784-byte database. Exact indexed ID reads measured p50 0.0094375 ms, p95 0.020895 ms and maximum 0.201695 ms over 1,000 reads. The summary also records 100-query measurements for names, vendor/product and criteria links. These are local synthetic measurements.

The broader inherited suite ran 481 tests with four assertion failures, one error and 59 skips. Four delegation failures reproduce on an untouched accepted baseline in a temporary Linux checkout. The frozen-source error is sensitive to Windows checkout line endings. Its four-test suite passed on the untouched baseline with LF checkout. Those unrelated engine tests were not modified.

A direct official NVD META probe timed out. The host cannot hold the accepted 2.56 GB catalog with its available disk. No live CPE archive, live applicability or full-data throughput claim is made.

## Compatibility and recovery

The sidecar is a new immutable file linked to the existing catalog snapshot. It does not migrate or overwrite historical catalogs. Resume is hash-bound replay from the beginning. Incomplete snapshots are rejected by the lookup adapter. An existing accepted output cannot be replaced. Read-only lookup requires the caller's pinned file digest.

The HTTP integration remains a reviewable proposal. Ossama can use assess/verify, inventory_component, catalog_records and CpeLookup through local documented interfaces. Original inventory observations retain applicability=not_assessed. Target applicability evidence is a separate receipt.

All inputs and screenshots from earlier frontend work remain in their branches. This engineering work used public documentation and authored fixtures. No paid or hosted inference, production/VPS operations, frontend edits or main merge occurred.

## Precise remaining actions

1. On a host with sufficient disk, install the pinned requirements, review the resource caps, then run bash scripts/product_intelligence.sh --output intelligence-output/live-review --live-cpe --catalog /path/to/accepted/catalog.sqlite. Keep live status incomplete until upstream metadata/hash interpretation and chunk pagination pass against actual official bytes.
2. Independently review CPE subset matching and NVD environmental assumptions before HTTP admission. Add broader NIST test vectors and Maven/GIT comparators only with accepted semantics.
3. Validate freshness thresholds and source shrinkage policy with source owners. The 20 percent shrink guard is a pilot default chosen in this implementation.
4. Extend CERT-FR details, OSV refresh and ANSSI references after blocking live source acceptance. Preserve source licenses and original scientific artifacts.

## Review delivery

Draft PR https://github.com/Maaskk/penguin-code-governance/pull/7 targets integration/r1-platform and was opened by HamzaElhaddaji. Implementation acceptance is pinned to d92d547. Documentation delivery was dce4ef6. A subsequent git merge-tree check against integration a2c8528 completed without conflicts. Team review and integration testing remain pending.
