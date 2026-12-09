import copy
import json
from pathlib import Path
import tempfile
import unittest

from app.certfr_refresh import refresh, previous_rows, freshness, parse_time

ID = "CERTFR-2026-AVI-001"
CLOCK = "2026-12-09T00:00:00+00:00"


def index(ident=ID, modified="2026-12-01T00:00:00+00:00"):
    return json.dumps(
        [dict(reference=ident, title="Authored advisory", last_revision_date=modified)]
    ).encode()


def detail(ident=ID):
    return json.dumps(
        dict(
            reference=ident,
            title="Authored advisory",
            summary="Authored public-style fixture",
            cves=[dict(name="CVE-2026-1000", url="https://example.invalid/cve")],
            affected_systems=[],
        )
    ).encode()


class CertfrRefreshTest(unittest.TestCase):
    def test_capture_reuse_and_immutable_prior(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = refresh(
                root / "first", "avis", index(), {ID: detail()}, as_of=CLOCK
            )
            before = (root / "first" / "records.jsonl").read_bytes()
            second = refresh(
                root / "second",
                "avis",
                index(),
                {},
                as_of=CLOCK,
                previous=root / "first",
            )
            self.assertEqual(second["counts"]["reused"], 1)
            self.assertEqual((root / "first" / "records.jsonl").read_bytes(), before)
            rows, _ = previous_rows(root / "second", "avis")
            self.assertEqual(rows[ID]["cve_ids"], ["CVE-2026-1000"])
            self.assertEqual(rows[ID]["applicability"], "not_assessed")
            with self.assertRaises(ValueError):
                refresh(root / "first", "avis", index(), {}, as_of=CLOCK)

    def test_modified_index_does_not_reuse_stale_detail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            refresh(root / "first", "avis", index(), {ID: detail()}, as_of=CLOCK)
            result = refresh(
                root / "next",
                "avis",
                index(modified="2026-12-08T00:00:00+00:00"),
                {},
                as_of=CLOCK,
                previous=root / "first",
            )
            self.assertEqual(result["counts"]["index_only"], 1)
            self.assertFalse(result["detail_coverage_complete"])

    def test_invalid_detail_is_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = refresh(
                Path(tmp) / "new",
                "avis",
                index(),
                {ID: b'{"reference":null}'},
                as_of=CLOCK,
            )
            self.assertEqual(result["counts"]["invalid"], 1)
            self.assertFalse(result["detail_coverage_complete"])

    def test_cached_tamper_and_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            refresh(root / "first", "avis", index(), {ID: detail()}, as_of=CLOCK)
            (root / "first" / "records.jsonl").write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                refresh(
                    root / "next",
                    "avis",
                    index(),
                    {},
                    as_of=CLOCK,
                    previous=root / "first",
                )
            with self.assertRaises(ValueError):
                refresh(
                    root / "other",
                    "avis",
                    index(),
                    {"CERTFR-2026-AVI-999": detail()},
                    as_of=CLOCK,
                )

    def test_freshness_clock_and_missing_timezone(self):
        now = parse_time(CLOCK)
        self.assertEqual(
            freshness("2026-12-01T00:00:00+00:00", now, 30, 300), "within_policy_age"
        )
        self.assertEqual(freshness("2020-01-01T00:00:00+00:00", now, 30, 300), "stale")
        self.assertEqual(
            freshness("2027-01-01T00:00:00+00:00", now, 30, 300), "future_timestamp"
        )
        self.assertEqual(
            freshness("2026-12-01", now, 30, 300), "unknown_timezone_or_date"
        )
