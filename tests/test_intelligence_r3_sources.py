"""Retained-source and authored archive regressions; no network or private inputs."""

import copy
import gzip
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch
from app.osv_retained import retain, validate, assessment_row
from app.dependency_assessment import assess, verify
from app.intelligence_cli import catalog_records
from app.cpe_documents import feed_documents, document_records
from app.cpe_snapshot import ingest, verify_input
from app.cpe_profile import ResourceProfile
from app.cpe_acquisition import acquire, probe
from test_intelligence_r2 import COMPONENT, SCOPE, SNAPSHOT, osv
from test_cpe_snapshot import feeds
from test_vulnerability_catalog import fixture_inputs


class ProjectionRegression(unittest.TestCase):
    def envelope(self, record=None):
        row = osv(matched=True)
        body = record if record is not None else row["record"]
        raw = json.dumps(body).encode()
        return retain(raw, source="osv:authored", record_id=body["id"]), raw

    def evaluate(self, envelope, component=COMPONENT, **context):
        row = assessment_row(envelope)
        result = assess(component, [row], SCOPE, SNAPSHOT, **context)
        self.assertTrue(verify(result, component, [row], SCOPE, SNAPSHOT, **context))
        self.assertEqual(
            result["assessment"]["advisory_results"][0]["source"], "osv:authored"
        )
        return result["assessment"]["aggregate"]

    def test_P01_legacy_projection_unknown(self):
        from app.vulnerability_catalog import build

        record = osv(matched=True)["record"]
        record["modified"] = "2026-01-01T00:00:00Z"
        sources = fixture_inputs()
        sources["osv:" + record["id"]] = json.dumps(record).encode()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "legacy.sqlite"
            manifest = build(path, sources, "2026-01-01")
            before = path.read_bytes()
            rows = catalog_records(
                path,
                manifest["snapshot"],
                [dict(kind="osv", id=record["id"], source="osv:" + record["id"])],
            )
            result = assess(COMPONENT, rows, SCOPE, manifest["snapshot"])
            self.assertEqual(result["assessment"]["aggregate"], "unknown")
            self.assertEqual(path.read_bytes(), before)

    def test_P02_raw_npm_pypi(self):
        for package, purl, version, endpoint in (
            (
                dict(ecosystem="npm", name="example"),
                "pkg:npm/example@1.2.0",
                "1.2.0",
                "2.0.0",
            ),
            (
                dict(ecosystem="PyPI", name="example"),
                "pkg:pypi/example@1.0",
                "1.0",
                "2.0",
            ),
        ):
            body = dict(
                id="x_AUTHORED",
                aliases=["CVE-2026-1000", "CVE-2026-1001"],
                affected=[
                    dict(
                        package=package,
                        ranges=[
                            dict(
                                type="ECOSYSTEM",
                                events=[dict(introduced="0"), dict(fixed=endpoint)],
                            )
                        ],
                    )
                ],
            )
            envelope, raw = self.envelope(body)
            self.assertEqual(envelope["raw_sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(validate(envelope), envelope)
            component = dict(COMPONENT, purl=purl, version=version)
            self.assertEqual(self.evaluate(envelope, component), "affected_range_match")

    def test_P03_tamper(self):
        envelope, raw = self.envelope()
        for field in (
            "projection",
            "raw_sha256",
            "raw_base64",
            "completeness",
            "source",
        ):
            bad = copy.deepcopy(envelope)
            if field == "projection":
                bad[field]["affected"][0]["ranges"] = []
            else:
                bad[field] = "altered"
            if field == "source":
                # Origin is local assertion: changing it changes envelope/row digests,
                # not a fictitious authenticated remote signature.
                self.assertNotEqual(assessment_row(bad), assessment_row(envelope))
            else:
                with self.assertRaises(ValueError):
                    validate(bad)

    def test_P04_unsupported(self):
        for ecosystem, kind, purl in (
            ("Maven", "ECOSYSTEM", "pkg:maven/example/example@1.2.0"),
            ("npm", "GIT", "pkg:npm/example@1.2.0"),
        ):
            row = osv(matched=True)["record"]
            row["affected"][0]["package"] = dict(
                ecosystem=ecosystem,
                name="example:example" if ecosystem == "Maven" else "example",
            )
            row["affected"][0]["ranges"][0]["type"] = kind
            env, _ = self.envelope(row)
            self.assertEqual(self.evaluate(env, dict(COMPONENT, purl=purl)), "unknown")

    def test_missing_truncated_duplicate_raw(self):
        for raw in (
            b'{"id":"x", "affected":[',
            b'{"id":"x"}',
            b'{"id":"x","affected":[],"affected":[{}]}',
        ):
            with self.assertRaises(ValueError):
                retain(raw, source="authored", record_id="x")

    def test_withdrawal_purl_and_malformed_preserved(self):
        row = osv(matched=True)["record"]
        row["withdrawn"] = "2026-01-01T00:00:00Z"
        env, _ = self.envelope(row)
        self.assertEqual(
            self.evaluate(env, as_of="2026-12-10T00:00:00Z"), "inactive_record"
        )
        del row["withdrawn"]
        for value in (
            None,
            dict(package=None),
            dict(
                package=dict(ecosystem="npm", name="example", purl="pkg:npm/other"),
                versions=["1.2.0"],
            ),
        ):
            row["affected"] = [value]
            env, _ = self.envelope(row)
            self.assertEqual(self.evaluate(env), "unknown")

    def test_retained_cli_roundtrip(self):
        from app.intelligence_cli import main
        from contextlib import redirect_stdout

        envelope, _ = self.envelope()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            request = root / "request.json"
            output = root / "receipt.json"
            data = dict(
                component=COMPONENT,
                scope=SCOPE,
                snapshot=SNAPSHOT,
                retained_osv=[envelope],
            )
            request.write_text(json.dumps(data))
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    main(["assess", "--input", str(request), "--output", str(output)]),
                    0,
                )
                self.assertEqual(
                    main(["verify", "--input", str(request), "--receipt", str(output)]),
                    0,
                )
                data["retained_osv"][0]["projection"]["affected"] = []
                request.write_text(json.dumps(data))
                self.assertEqual(
                    main(["verify", "--input", str(request), "--receipt", str(output)]),
                    2,
                )

    def test_capture_time_and_oversize(self):
        env, _ = self.envelope()
        self.assertIsNone(env["captured_at"])
        with self.assertRaises(ValueError):
            retain(b"x" * (1024 * 1024 + 1), source="authored", record_id="x")
        with self.assertRaises(ValueError):
            retain(b"{}", source="authored", record_id="x", captured_at="2026-01-01")


def tar_source(root, data, members, suffix=b""):
    original = json.loads(gzip.decompress(data["dictionary"][0].read_bytes()))
    original.update(startIndex=0, resultsPerPage=1)
    payload = json.dumps(original).encode()
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        for name, kind in members:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.size = len(payload) if kind == tarfile.REGTYPE else 0
            archive.addfile(info, io.BytesIO(payload) if info.size else None)
    expanded = raw.getvalue() + suffix
    path = root / "authored.tar.gz"
    path.write_bytes(gzip.compress(expanded, mtime=0))
    meta = f"lastModifiedDate:2026-01-01T00:00:00Z\nsize:{len(expanded)}\ngzSize:{path.stat().st_size}\nsha256:{hashlib.sha256(expanded).hexdigest()}".encode()
    return path, meta


class FeedRegression(unittest.TestCase):
    def test_F01_hash_domains(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = feeds(root)
            path, rawmeta = tar_source(root, data, [("chunk.json", tarfile.REGTYPE)])
            compressed = path.read_bytes()
            expanded = gzip.decompress(compressed)
            with tarfile.open(fileobj=io.BytesIO(expanded)) as arc:
                member = arc.extractfile(arc.next()).read()
            hashes = {
                k: hashlib.sha256(v).hexdigest()
                for k, v in dict(
                    compressed=compressed, expanded=expanded, member=member
                ).items()
            }
            self.assertEqual(len(set(hashes.values())), 3)
            meta = dict(
                size=len(expanded),
                compressed_size=len(compressed),
                sha256=hashes["expanded"],
            )
            self.assertEqual(
                verify_input(path, meta, time.monotonic() + 10), hashes["compressed"]
            )
            for domain in ("compressed", "member"):
                with self.assertRaises(ValueError):
                    verify_input(
                        path, dict(meta, sha256=hashes[domain]), time.monotonic() + 10
                    )

    def test_F02_unsafe_and_duplicate_preserve_prior(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = feeds(root)
            prior = root / "prior.sqlite"
            ingest(prior, data, "a" * 64)
            before = prior.read_bytes()
            for index, members in enumerate(
                [
                    [
                        ("chunk.json", tarfile.REGTYPE),
                        ("./chunk.json", tarfile.REGTYPE),
                    ],
                    [("../escape.json", tarfile.REGTYPE)],
                    [("link.json", tarfile.SYMTYPE)],
                    [("fifo.json", tarfile.FIFOTYPE)],
                    [("dir.json", tarfile.DIRTYPE)],
                ]
            ):
                changed = dict(data)
                changed["dictionary"] = tar_source(root, data, members)
                with self.assertRaises(ValueError):
                    ingest(
                        root / f"invalid-{index}.sqlite",
                        changed,
                        "a" * 64,
                        previous=prior,
                    )
                self.assertEqual(prior.read_bytes(), before)

    def test_F03_sequence_and_resume(self):
        for changes in (
            dict(startIndex=1),
            dict(startIndex=-1),
            dict(resultsPerPage=2),
            dict(version="1.0"),
            dict(totalResults=2),
        ):
            body = dict(
                version="2.0",
                startIndex=0,
                resultsPerPage=1,
                totalResults=1,
                products=[{}],
            )
            body.update(changes)
            with self.assertRaises(ValueError):
                list(
                    document_records(
                        iter([io.StringIO(json.dumps(body))]), "products", {}
                    )
                )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = feeds(root)
            prior = root / "prior.sqlite"
            ingest(prior, data, "a" * 64)
            before = prior.read_bytes()
            output = root / "resume.sqlite"
            with self.assertRaises(InterruptedError):
                ingest(output, data, "a" * 64, interrupt_after=1, batch_size=1)
            self.assertTrue(ingest(output, data, "a" * 64, previous=prior)["complete"])
            self.assertEqual(prior.read_bytes(), before)

    def test_F04_no_archive_consent(self):
        with tempfile.TemporaryDirectory() as tmp, patch(
            "app.cpe_acquisition.download"
        ) as download:
            with self.assertRaises(ValueError):
                acquire(Path(tmp) / "not-authorized")
            with self.assertRaises(ValueError):
                acquire(Path(tmp) / "unverified", allow_archive_download=True)
            with self.assertRaises(ValueError):
                acquire(
                    Path(tmp) / "fixture-profile",
                    allow_archive_download=True,
                    profile=ResourceProfile(),
                )
            download.assert_not_called()

    def test_trailing_tar_and_json_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = feeds(root)
            for suffix in (b"hidden archive", b"x" * 1024):
                path, _ = tar_source(
                    root, data, [("chunk.json", tarfile.REGTYPE)], suffix
                )
                with feed_documents(path) as docs, self.assertRaises(ValueError):
                    list(document_records(docs, "products", {}))
            with self.assertRaises(ValueError):
                list(
                    document_records(
                        iter(
                            [
                                io.StringIO(
                                    '{"version":"2.0","totalResults":1,"products":[{}]} junk'
                                )
                            ]
                        ),
                        "products",
                        {},
                    )
                )

    def test_expansion_budget_and_incomplete_tar(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = feeds(root)
            path, meta = tar_source(root, data, [("chunk.json", tarfile.REGTYPE)])
            with feed_documents(path, max_member_bytes=10) as docs, self.assertRaises(
                ValueError
            ):
                list(document_records(docs, "products", {}))
            with self.assertRaises(ValueError):
                verify_input(
                    path,
                    dict(size=1, compressed_size=path.stat().st_size, sha256="a" * 64),
                    time.monotonic() + 10,
                )
            # Remove both EOF markers and all tar padding; payload block remains valid.
            raw = gzip.decompress(path.read_bytes())[:1024]
            path.write_bytes(gzip.compress(raw))
            with feed_documents(path) as docs, self.assertRaises(ValueError):
                list(document_records(docs, "products", {}))

    def test_metadata_transport_error_is_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp, patch(
            "app.cpe_acquisition.download",
            side_effect=OSError("authored offline failure"),
        ):
            result = probe(Path(tmp) / "probe")
            self.assertEqual(result["status"], "incomplete")
            self.assertEqual(result["archive_downloads"], 0)
            self.assertTrue(
                all(
                    row["status"] == "unavailable" for row in result["sources"].values()
                )
            )
