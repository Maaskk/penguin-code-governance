"""Independent regression cases for the R2 engineering review."""

import copy
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from app.dependency_assessment import (
    assess,
    verify,
    identity,
    osv_status,
    interval_match,
)
from app.cpe_lookup import CpeLookup
from app.cpe_snapshot import ingest, sha_file
from app.intelligence_cli import catalog_records
from test_cpe_snapshot import feeds, NAME
from test_dependency_assessment import COMPONENT, SCOPE, CPE

SNAPSHOT = "c" * 64


def osv(ident="x_FIXTURE-1", *, matched=False, aliases=None):
    body = dict(
        id=ident,
        affected=[
            dict(
                package=dict(ecosystem="npm", name="example"),
                ranges=[
                    dict(
                        type="SEMVER",
                        events=[
                            dict(introduced="0"),
                            dict(fixed="2.0.0" if matched else "1.0.0"),
                        ],
                    )
                ],
            )
        ],
    )
    if aliases is not None:
        body["aliases"] = aliases
    return dict(source="osv", id=ident, record=body)


def nvd(ident="CVE-2026-1000", *, leaves=None, operator="OR"):
    body = dict(
        id=ident,
        configurations_retained=True,
        configurations=[
            dict(
                operator=operator,
                cpeMatch=leaves or [dict(criteria=CPE, vulnerable=True)],
            )
        ],
    )
    return dict(source="nvd", id=ident, record=body)


def mapping(component=COMPONENT, target=CPE):
    return dict(
        status="reviewed",
        authority="authored-test-reviewer",
        evidence_ref="fixture:mapping",
        component_ref=component["source_ref"],
        repository=SCOPE["repository"],
        revision=SCOPE["revision"],
        purl=component["purl"],
        target_cpe=target,
        comparator="semver",
    )


def environment(platforms=None, complete=False):
    return dict(
        repository=SCOPE["repository"],
        revision=SCOPE["revision"],
        complete=complete,
        evidence_ref="fixture:environment",
        platforms=platforms or [],
    )


def result(records, **context):
    return assess(COMPONENT, records, SCOPE, SNAPSHOT, **context)["assessment"]


class ReviewRegression(unittest.TestCase):
    def test_A01_unrelated_advisories_remain_separate(self):
        data = result([osv(), nvd()], target_cpe=CPE, mapping=mapping())
        self.assertEqual(len(data["advisory_groups"]), 2)
        self.assertEqual(data["aggregate"], "affected_range_match")

    def test_A02_proven_alias_conflicts_in_one_group(self):
        data = result([osv(aliases=["CVE-2026-1000"]), nvd()], mapping=mapping())
        self.assertEqual(len(data["advisory_groups"]), 1)
        self.assertEqual(data["advisory_groups"][0]["status"], "conflict")
        self.assertTrue(data["advisory_groups"][0]["identity_evidence"])

    def test_A03_conflicting_duplicate_source_rejected(self):
        with self.assertRaises(ValueError):
            result([osv(), osv(matched=True)])

    def test_A04_contradictory_package_purl_unknown(self):
        row = osv(matched=True)
        row["record"]["affected"][0]["package"]["purl"] = "pkg:npm/other"
        self.assertEqual(result([row])["aggregate"], "unknown")

    def test_A05_null_package_unknown(self):
        row = osv(matched=True)
        row["record"]["affected"][0]["package"] = None
        self.assertEqual(result([row])["aggregate"], "unknown")

    def test_A06_null_range_unknown(self):
        row = osv(matched=True)
        row["record"]["affected"][0]["ranges"] = [None]
        self.assertEqual(result([row])["aggregate"], "unknown")

    def test_A07_exclusive_intervals_may_touch(self):
        events = [
            dict(introduced="0"),
            dict(fixed="1.0.0"),
            dict(introduced="1.0.0"),
            dict(fixed="2.0.0"),
        ]
        self.assertTrue(interval_match(events, "1.0.0", "semver"))

    def test_A08_inclusive_intervals_cannot_overlap(self):
        events = [
            dict(introduced="0"),
            dict(last_affected="1.0.0"),
            dict(introduced="1.0.0"),
        ]
        with self.assertRaises(ValueError):
            interval_match(events, "1.0.0", "semver")

    def test_A09_complete_explicit_versions_list(self):
        row = osv()
        entry = row["record"]["affected"][0]
        entry.pop("ranges")
        entry["versions"] = ["1.2.1"]
        self.assertEqual(result([row])["aggregate"], "evaluated_nonmatch")
        row["record"]["affected_retained"] = False
        self.assertEqual(result([row])["aggregate"], "unknown")

    def test_N01_missing_mapping_unknown(self):
        self.assertEqual(result([nvd()], target_cpe=CPE)["aggregate"], "unknown")

    def test_N02_mapped_version_must_match(self):
        self.assertEqual(
            result([nvd()], mapping=mapping(target=CPE.replace("1.2.0", "2.0.0")))[
                "aggregate"
            ],
            "unknown",
        )

    def test_N03_incomplete_environment_cannot_exclude(self):
        leaves = [
            dict(criteria=CPE, vulnerable=True),
            dict(criteria="cpe:2.3:o:example:os:1:*:*:*:*:*:*:*", vulnerable=False),
        ]
        observed = [
            dict(
                cpe="cpe:2.3:o:example:other:1:*:*:*:*:*:*:*",
                comparator=None,
                evidence_ref="fixture:other",
            )
        ]
        self.assertEqual(
            result(
                [nvd(leaves=leaves, operator="AND")],
                mapping=mapping(),
                environment=environment(observed),
            )["aggregate"],
            "unknown",
        )

    def test_N04_complete_environment_can_exclude(self):
        leaves = [
            dict(criteria=CPE, vulnerable=True),
            dict(criteria="cpe:2.3:o:example:os:1:*:*:*:*:*:*:*", vulnerable=False),
        ]
        self.assertEqual(
            result(
                [nvd(leaves=leaves, operator="AND")],
                mapping=mapping(),
                environment=environment(complete=True),
            )["aggregate"],
            "evaluated_nonmatch",
        )

    def test_N05_environment_requires_own_comparator(self):
        os_cpe = "cpe:2.3:o:example:os:10:*:*:*:*:*:*:*"
        leaves = [
            dict(criteria=CPE, vulnerable=True),
            dict(
                criteria=os_cpe.replace(":10:", ":*:"),
                vulnerable=False,
                versionStartIncluding="2",
            ),
        ]
        platforms = [dict(cpe=os_cpe, comparator=None, evidence_ref="fixture:os")]
        self.assertEqual(
            result(
                [nvd(leaves=leaves, operator="AND")],
                mapping=mapping(),
                environment=environment(platforms, True),
            )["aggregate"],
            "unknown",
        )

    def test_N06_context_cannot_prove_vulnerable_target(self):
        row = nvd(
            leaves=[
                dict(
                    criteria=CPE.replace("example:service", "other:product"),
                    vulnerable=True,
                ),
                dict(criteria="cpe:2.3:o:example:os:1:*:*:*:*:*:*:*", vulnerable=False),
            ]
        )
        env = environment(
            [
                dict(
                    cpe="cpe:2.3:o:example:os:1:*:*:*:*:*:*:*",
                    comparator=None,
                    evidence_ref="fixture:os",
                )
            ],
            True,
        )
        self.assertNotEqual(
            result([row], mapping=mapping(), environment=env)["aggregate"],
            "affected_range_match",
        )

    def test_N07_malformed_leaf_unknown(self):
        row = nvd()
        row["record"]["configurations"][0]["cpeMatch"] = [None]
        self.assertEqual(result([row], mapping=mapping())["aggregate"], "unknown")

    def test_S01_non_nvd_attribution_preserved(self):
        from app.vulnerability_catalog import build
        from test_vulnerability_catalog import fixture_inputs

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "catalog.sqlite"
            manifest = build(path, fixture_inputs(), "2026-01-01")
            with sqlite3.connect(path) as db:
                db.execute(
                    "INSERT INTO entries VALUES(?,?,?,?,?)",
                    (
                        "advisories",
                        "CERTFR-TEST",
                        "certfr",
                        "fixture",
                        json.dumps(dict(id="CERTFR-TEST")),
                    ),
                )
            rows = catalog_records(
                path,
                manifest["snapshot"],
                [dict(kind="advisories", id="CERTFR-TEST", source="certfr")],
            )
            self.assertEqual(rows[0]["source"], "certfr")
            self.assertEqual(result(rows)["aggregate"], "unknown")

    def test_S02_sidecar_replacement_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "snapshot.sqlite"
            ingest(path, feeds(root), "a" * 64)
            lookup = CpeLookup(
                path, database_sha256=sha_file(path), catalog_snapshot="a" * 64
            )
            with sqlite3.connect(path) as db:
                db.execute("UPDATE records SET body='{}'")
            with self.assertRaises(ValueError):
                lookup.matches(NAME)

    def test_S03_catalog_batch_mutation_rejected(self):
        from app.snapshot_session import VerifiedDatabase

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.sqlite"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE records(id INTEGER)")
            digest = sha_file(path)
            with self.assertRaises(ValueError):
                with VerifiedDatabase(path, expected_sha256=digest) as session:
                    session.db.execute("SELECT * FROM records").fetchall()
                    with path.open("ab") as stream:
                        stream.write(b"tamper")

    def test_S04_wal_sidecar_rejected(self):
        from app.snapshot_session import VerifiedDatabase

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.sqlite"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE records(id INTEGER)")
            Path(str(path) + "-wal").write_bytes(b"uncheckpointed")
            with self.assertRaises(ValueError):
                with VerifiedDatabase(path):
                    pass

    def test_S05_physical_digest_changes_receipt(self):
        a = assess(
            COMPONENT, [osv()], SCOPE, SNAPSHOT, catalog_database_sha256="a" * 64
        )
        b = assess(
            COMPONENT, [osv()], SCOPE, SNAPSHOT, catalog_database_sha256="b" * 64
        )
        self.assertNotEqual(a["sha256"], b["sha256"])

    def test_I01_inventory_context_mismatch(self):
        from app.intelligence_cli import prepare_inputs
        from app.dependency_inventory import project
        from test_dependency_inventory import fixture_payloads

        inventory = project(fixture_payloads())
        request = dict(
            inventory=inventory,
            scope=SCOPE,
            snapshot=SNAPSHOT,
            records=[],
            inventory_context=dict(repository="wrong/repo", revision=SCOPE["revision"]),
        )
        with self.assertRaises(ValueError):
            prepare_inputs(request)

    def test_I02_policy_or_library_tamper_rejected(self):
        receipt = assess(COMPONENT, [osv()], SCOPE, SNAPSHOT)
        receipt["assessment"]["policy"] = "other"
        self.assertFalse(verify(receipt, COMPONENT, [osv()], SCOPE, SNAPSHOT))

    def test_I03_inventory_unchanged(self):
        before = copy.deepcopy(COMPONENT)
        result([osv(matched=True)])
        self.assertEqual(COMPONENT, before)

    def test_F01_metadata_probe_never_downloads_archive(self):
        from app.cpe_acquisition import probe

        with patch("app.cpe_acquisition.download") as get:

            def write(url, path, maximum, deadline):
                self.assertTrue(url.endswith(".meta"))
                Path(path).write_bytes(
                    f"lastModifiedDate:2026-01-01T00:00:00Z\nsize:999999999999\ngzSize:999999999999\nsha256:{'a'*64}".encode()
                )

            get.side_effect = write
            with tempfile.TemporaryDirectory() as tmp:
                report = probe(Path(tmp) / "probe")
                self.assertEqual(report["status"], "over_budget")
                self.assertEqual(get.call_count, 2)

    def test_F02_chunk_gap_rejected(self):
        import io
        from app.cpe_documents import document_records

        doc = dict(
            version="2.0", startIndex=1, resultsPerPage=1, totalResults=2, products=[{}]
        )
        with self.assertRaises(ValueError):
            list(document_records(iter([io.StringIO(json.dumps(doc))]), "products", {}))

    def test_F03_resume_preserves_prior(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = feeds(root)
            old = root / "old.sqlite"
            ingest(old, source, "a" * 64)
            before = sha_file(old)
            with self.assertRaises(InterruptedError):
                ingest(
                    root / "next.sqlite",
                    source,
                    "a" * 64,
                    batch_size=1,
                    interrupt_after=1,
                )
            ingest(root / "next.sqlite", source, "a" * 64, previous=old)
            self.assertEqual(sha_file(old), before)

    def test_F04_unsupported_source_unknown(self):
        row = dict(
            source="certfr",
            format="unsupported",
            kind="advisories",
            id="CERTFR-TEST",
            record=dict(id="CERTFR-TEST"),
        )
        self.assertEqual(result([row])["aggregate"], "unknown")

    def test_v1_receipts_explicitly_rejected(self):
        receipt = assess(COMPONENT, [osv()], SCOPE, SNAPSHOT)
        receipt["assessment"]["schema"] = "appsec.dependency-assessment.v1"
        self.assertFalse(verify(receipt, COMPONENT, [osv()], SCOPE, SNAPSHOT))
