"""H17 vectors for metadata, member integrity, sequencing and explicit blockers."""

import copy
import gzip
import hashlib
import io
import json
import tarfile
import unittest
from app.intelligence_feed_preflight import (
    preflight,
    verify_preflight,
    MAX_COMPRESSED,
    MAX_EXPANDED,
)
from intelligence_r4_feed_fixtures import fixture


class FeedPreflightTest(unittest.TestCase):
    def test_F01_authored_domains(self):
        for domain in ("expanded_tar", "ordered_members"):
            manifest, archive = fixture(domain)
            value = preflight(manifest, archive)
            self.assertEqual(value["evidence"]["status"], "authored_fixture_verified")
            self.assertTrue(verify_preflight(value, manifest, archive))
            self.assertFalse(value["evidence"]["official_source_accepted"])
            self.assertNotEqual(
                manifest["compressed"]["sha256"], manifest["expanded_tar"]["sha256"]
            )
            self.assertNotEqual(
                manifest["members"][0]["sha256"], manifest["expanded_tar"]["sha256"]
            )

    def test_F02_missing_member(self):
        manifest, archive = fixture()
        manifest["members"].pop()
        manifest["complete"] = False
        with self.assertRaises(ValueError):
            preflight(manifest, archive)

    def test_F03_reordered_or_duplicate(self):
        manifest, archive = fixture()
        for rows in (list(reversed(manifest["members"])), [manifest["members"][0]] * 2):
            changed = copy.deepcopy(manifest)
            changed["members"] = rows
            with self.assertRaises(ValueError):
                preflight(changed, archive)

    def test_F04_wrong_hash_domain(self):
        manifest, archive = fixture()
        manifest["aggregate"]["sha256"] = manifest["compressed"]["sha256"]
        with self.assertRaises(ValueError):
            preflight(manifest, archive)
        manifest["aggregate"]["domain"] = "compressed"
        with self.assertRaises(ValueError):
            preflight(manifest, archive)

    def test_F05_path_traversal(self):
        for name in (
            "../outside.json",
            "/absolute.json",
            "a/../b.json",
            "a//b.json",
            "C:/x.json",
            "a\\x.json",
        ):
            manifest, archive = fixture(names=(name,))
            with self.subTest(name=name), self.assertRaises(ValueError):
                preflight(manifest, archive)

    def test_F06_size_budget(self):
        manifest, archive = fixture()
        manifest["compressed"]["bytes"] = MAX_COMPRESSED + 1
        with self.assertRaises(ValueError):
            preflight(manifest, archive)
        manifest, archive = fixture()
        manifest["expanded_tar"]["bytes"] = MAX_EXPANDED + 1
        with self.assertRaises(ValueError):
            preflight(manifest, archive)

    def test_F07_invalid_metadata(self):
        for field, value in (
            ("bytes", True),
            ("bytes", -1),
            ("sha256", "invalid"),
            ("sha256", "A" * 64),
        ):
            manifest, archive = fixture()
            manifest["compressed"][field] = value
            with self.assertRaises(ValueError):
                preflight(manifest, archive)
        manifest, archive = fixture()
        manifest["source_id"] = "arbitrary-url"
        with self.assertRaises(ValueError):
            preflight(manifest, archive)

    def test_F08_incomplete_and_interrupted(self):
        manifest, archive = fixture()
        manifest["complete"] = False
        result = preflight(manifest, archive)
        self.assertEqual(result["evidence"]["status"], "blocked")
        self.assertIn("manifest_incomplete", result["evidence"]["blocking_reasons"])
        with self.assertRaises(ValueError):
            preflight(manifest, archive[: len(archive) // 2])

    def test_F09_official_unknown_stays_blocked(self):
        manifest, archive = fixture()
        manifest.update(source_mode="official_feed", source_id="nvd.cpe_dictionary")
        manifest["aggregate"] = dict(domain="unknown", bytes=None, sha256=None)
        value = preflight(manifest, archive)
        self.assertEqual(value["evidence"]["status"], "blocked")
        self.assertFalse(value["evidence"]["official_source_accepted"])
        # Even a caller asserting a fixture domain cannot authenticate official semantics.
        manifest["aggregate"] = dict(domain="expanded_tar", **manifest["expanded_tar"])
        self.assertEqual(preflight(manifest, archive)["evidence"]["status"], "blocked")

    def test_F10_missing_headers(self):
        manifest, archive = fixture(headers=False)
        value = preflight(manifest, archive)
        self.assertEqual(value["evidence"]["status"], "blocked")
        self.assertIn("observed_headers_absent", value["evidence"]["blocking_reasons"])

    def test_F11_metadata_only_not_accepted(self):
        manifest, _ = fixture()
        value = preflight(manifest)
        self.assertEqual(value["evidence"]["status"], "blocked")
        self.assertIn("archive_not_checked", value["evidence"]["blocking_reasons"])

    def test_F12_chunk_gap_overlap_total(self):
        for field, value in (
            ("startIndex", 0),
            ("startIndex", 3),
            ("totalResults", 3),
            ("resultsPerPage", 2),
            ("version", "1.0"),
        ):
            manifest, archive = fixture()
            manifest["members"][1]["header"][field] = value
            with self.assertRaises(ValueError):
                preflight(manifest, archive)

    def test_F13_manifest_tamper_verify(self):
        manifest, archive = fixture()
        value = preflight(manifest, archive)
        value["evidence"]["status"] = "accepted"
        self.assertFalse(verify_preflight(value, manifest, archive))
        self.assertFalse(verify_preflight({}, manifest, archive))

    def test_F14_unsafe_archive_member_types(self):
        manifest, _ = fixture(names=("link.json",))
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            row = tarfile.TarInfo("link.json")
            row.type = tarfile.SYMTYPE
            row.linkname = "outside"
            archive.addfile(row)
        expanded = buffer.getvalue()
        raw = gzip.compress(expanded, mtime=0)
        manifest["compressed"] = dict(
            bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()
        )
        manifest["expanded_tar"] = dict(
            bytes=len(expanded), sha256=hashlib.sha256(expanded).hexdigest()
        )
        manifest["aggregate"] = dict(domain="expanded_tar", **manifest["expanded_tar"])
        with self.assertRaisesRegex(ValueError, "unsupported_archive_member"):
            preflight(manifest, raw)

    def test_F15_trailing_and_excessive_expansion(self):
        manifest, archive = fixture()
        expanded = gzip.decompress(archive) + b"hidden"
        raw = gzip.compress(expanded, mtime=0)
        manifest["compressed"] = dict(
            bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()
        )
        manifest["expanded_tar"] = dict(
            bytes=len(expanded), sha256=hashlib.sha256(expanded).hexdigest()
        )
        manifest["aggregate"] = dict(domain="expanded_tar", **manifest["expanded_tar"])
        with self.assertRaisesRegex(ValueError, "trailing_archive_bytes"):
            preflight(manifest, raw)
        raw = gzip.compress(b"0" * (MAX_EXPANDED + 1), mtime=0)
        manifest, _ = fixture()
        manifest["compressed"] = dict(
            bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()
        )
        with self.assertRaises(ValueError):
            preflight(manifest, raw)

    def test_F16_observed_member_digest_and_header(self):
        manifest, archive = fixture()
        manifest["members"][0]["sha256"] = "a" * 64
        with self.assertRaises(ValueError):
            preflight(manifest, archive)
        manifest, archive = fixture()
        manifest["members"][0]["header"] = None
        self.assertEqual(preflight(manifest, archive)["evidence"]["status"], "blocked")

    def test_F17_input_unchanged(self):
        manifest, archive = fixture()
        before = copy.deepcopy(manifest)
        preflight(manifest, archive)
        self.assertEqual(manifest, before)

    def test_F18_no_caller_structure_aliasing(self):
        manifest, archive = fixture()
        before = copy.deepcopy(manifest)
        value = preflight(manifest, archive)
        value["evidence"]["compressed"]["bytes"] = 1
        self.assertEqual(manifest, before)
        self.assertFalse(verify_preflight(value, manifest, archive))

    def test_F19_metadata_sizes_consistent_without_archive(self):
        manifest, _ = fixture("ordered_members")
        manifest["aggregate"]["bytes"] += 1
        with self.assertRaises(ValueError):
            preflight(manifest)
        manifest, _ = fixture()
        manifest["expanded_tar"]["bytes"] = 1
        with self.assertRaises(ValueError):
            preflight(manifest)
        manifest, _ = fixture()
        manifest["aggregate"]["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            preflight(manifest)
