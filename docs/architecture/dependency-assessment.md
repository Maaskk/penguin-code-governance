> Historical R1 contract. Current implementation uses [the v2 contract](dependency-assessment-v2.md); v1 receipt verification is explicitly rejected.

# Dependency intelligence integration

Hamza intelligence branch is based on accepted engine cfe7e5db8e70875281c81cd3b5de4b7a75debf6a. Coordination docs were read from integration/r1-platform at 4c74188. Application and operational modules are outside this change.

## Local setup and acceptance

Python 3.12 and SQLite JSON support are required. Install the pinned dependencies in a local environment.

```sh
python -m pip install -r requirements-intelligence.txt
bash scripts/product_intelligence.sh --output intelligence-output/new-run
```

Output directory must be new. The runner records actual test counts, a source manifest, source hashes, database size and query plans. Its benchmark has 1,000 authored dictionary rows and one authored criteria record. It measures 1,000 ID lookups and 100 reads each for names, vendor/product and criteria links. This dataset does not measure production catalog performance.

## CPE storage and acquisition

The existing bulk reader and NVD META parser are reused. CPE data lives in a normalized sidecar linked by the existing catalog snapshot identity. The historical catalog is read-only.

```sh
python -m app.intelligence_cli cpe-import --dictionary dictionary.tar.gz --dictionary-meta dictionary.meta --match match.tar.gz --match-meta match.meta --catalog-snapshot CATALOG_SHA256 --output new-cpe.sqlite
```

Supply the actual catalog SHA-256 in place of CATALOG_SHA256. The CLI returns a manifest and the new database file digest. The importer accepts JSON gzip fixtures and streamed tar.gz JSON chunks. It never extracts members onto disk. Chunks must have contiguous offsets, consistent total counts and schema version 2.0. Actual NVD chunk metadata still requires live validation.

Limits are 64 MiB compressed per feed, 128 MiB expanded per feed, 16 MiB shared reader buffer, 1 MiB canonical record, 10,000 links per record, one million records per source and 100 rows per transaction. The default import deadline is 120 seconds. The disk check retains 512 MiB plus three expanded-feed budgets. These are pilot defaults chosen for this machine's approximately 1.1 GB free disk.

An exclusive lock prevents concurrent writers for the same destination. A failed import leaves a partial database that readers reject until complete. Resume re-verifies the complete feed hashes, replays from the beginning and skips identical committed rows. This saves committed database work, but it does not seek to a byte offset. A conflicting stable ID aborts publication. Published paths are never replaced. Publication uses an exclusive filesystem hard link on the same filesystem.

A process crash may leave a lock. Verify the owning process has stopped, inspect the partial database and input hashes, then remove only that specific stale lock before retrying. The program does not guess whether a lock is stale.

Use optional --previous with cpe-import for a read-only prior snapshot comparison. It rejects version regression, changed content under the same version and source shrinkage greater than 20 percent. The threshold is a conservative pilot default. Full refresh parses all supplied bytes into a new snapshot. It does not implement HTTP delta feeds, automatic age-based freshness policy or retention pruning.

Exact CPE relationships are available through CpeLookup(path, database_sha256=..., catalog_snapshot=...). The caller pins the published file digest and the linked catalog identity. The result preserves dictionary records, deprecation metadata and match records. A declared dictionary relationship does not assess vulnerability applicability.

Explicit live mode is available as follows.

```sh
bash scripts/product_intelligence.sh --output intelligence-output/new-live-run --live-cpe --catalog /path/to/accepted/catalog.sqlite
```

It uses fixed official NVD HTTPS endpoints, direct connections without inherited proxies, no redirects, bounded META and archive downloads and a total acquisition deadline. It checks META limits before archive acquisition. Official full feeds exceed the local pilot caps. Raising limits requires a machine with measured disk capacity and a reviewed resource configuration. No full feed was downloaded in this checkpoint. The direct official META probe timed out.

## Assessment adapter

The existing dependency inventory schema stays unchanged. New output uses appsec.dependency-assessment.v1.

```sh
python -m app.intelligence_cli assess --input request.json --output receipt.json
python -m app.intelligence_cli verify --input request.json --receipt receipt.json
```

Input contains component, records, scope and snapshot. Optional context is target_cpe, environment and comparator. Scope contains repository, exact revision, canonical inventory_sha256 and component_ref. The component reference must match source_ref. For a real admitted inventory, supply inventory instead of component. The CLI validates the original inventory and its canonical digest, then selects one exact component reference.

With --catalog, replace explicit records with bounded selectors containing kind, id and source. Catalog queries bind the exact logical snapshot and open the database read-only. The receipt includes its file digest. Missing selected records remain explicit unknown evidence. Selectors accept existing OSV, advisories and cve_records entries. OSV affected data is evaluated only when the retained-data flag is true. This does not add a competing catalog or change its HTTP response.

The receipt binds input hashes, snapshot, comparator package versions, policy, per-source record hashes, source results, traces, limitations and review_required. Verification recomputes the full deterministic result and compares it to the supplied receipt. Hashes establish reproducibility, not upstream signatures.

## Supported semantics

- Exact PURL identity for PyPI, npm including scopes and Maven including namespaces. Missing versions, qualifiers, subpaths, unsupported types and version disagreement remain unknown. Bare-name and fuzzy CPE mapping are absent.
- PEP 440 through packaging 25.0 and SemVer through semantic-version 2.10.0. Maven identity is retained, with version ordering explicitly unsupported.
- OSV explicit affected versions and supported ECOSYSTEM or SEMVER intervals. Introduced is inclusive, fixed and limit are exclusive, last_affected is inclusive. Limit does not claim a fix. Multiple disjoint intervals, withdrawn records and invalid ordering have explicit outcomes. GIT ranges remain unknown.
- CPE formatted binding with escaped punctuation, ANY and NA. Exact literal matching is case-insensitive. Unsupported wildcard matching returns unknown. This is a documented subset of NIST naming and matching.
- NVD configuration AND/OR, conservative negation, target versus contextual leaves, bounded recursion, explicit comparator range bounds and missing environment. A matched context cannot combine with a vulnerable target from an unrelated branch. Unsupported or incomplete projections remain unknown.
- Source disagreement preserves individual results and produces conflict. An affected-range match does not establish exploitability. Source mapping and CPE context are explicit supplied evidence, with no fuzzy identity inference.

No automatic finding closure, severity replacement or human review mutation occurs. HTTP admission of assessment receipts remains an integration proposal for Ossama.

## Sources reviewed

[OSV schema](https://ossf.github.io/osv-schema/) defines the version-event model. [NIST IR 7695](https://csrc.nist.gov/pubs/ir/7695/final) defines CPE naming. [NVD feeds](https://nvd.nist.gov/vuln/data-feeds) and the [NIST NVD technical updates](https://www.nist.gov/itl/nvd) describe the JSON 2.0 tar.gz chunk feeds. Upstream publisher checksum behavior and current feed chunk headers require acceptance against actual downloaded official bytes before claiming full feed support. Parsed test feeds are authored fixtures.

## Remaining acceptance

Full official-feed and existing 2.56 GB catalog acceptance require a host with sufficient storage. Maven ordering, GIT graph evidence, general CPE pattern matching, full snapshot freshness policy, large-catalog performance and H5 CERT-FR/OSV/ANSSI expansion remain incomplete. Keep each unsupported case unknown until its implementation and independent expected cases are accepted.
