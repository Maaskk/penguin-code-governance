from contextlib import closing
import gzip
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from app.cpe_snapshot import ingest, cpe_fields
from app.cpe_snapshot import record
from unittest.mock import patch
from types import SimpleNamespace

ID = "00000000-0000-4000-8000-000000000001"
MATCH = "00000000-0000-4000-8000-000000000002"
NAME = "cpe:2.3:a:example:service:1.0.0:*:*:*:*:*:*:*"


def feeds(root, *, duplicate=False, conflict=False, orphan=False):
    body = dict(
        cpeNameId=ID,
        cpeName=NAME,
        created="2026-01-01T00:00:00Z",
        lastModified="2026-01-01T00:00:00Z",
        deprecated=False,
        titles=[dict(title="Authored fixture", lang="en")],
    )
    products = [dict(cpe=body)]
    if duplicate:
        products.append(dict(cpe=dict(body, deprecated=conflict)))
    match = dict(
        matchCriteriaId=MATCH,
        criteria=NAME,
        created=body["created"],
        lastModified=body["lastModified"],
        status="Active",
        matches=[dict(cpeNameId=MATCH if orphan else ID, cpeName=NAME)],
    )
    result = {}
    for kind, key, rows in [
        ("dictionary", "products", products),
        ("match", "matchStrings", [dict(matchString=match)]),
    ]:
        raw = json.dumps(
            dict(version="2.0", totalResults=len(rows), **{key: rows})
        ).encode()
        path = root / (kind + ".gz")
        path.write_bytes(gzip.compress(raw, mtime=0))
        meta = f"lastModifiedDate:2026-01-01T00:00:00Z\nsize:{len(raw)}\ngzSize:{path.stat().st_size}\nsha256:{hashlib.sha256(raw).hexdigest()}".encode()
        result[kind] = (path, meta)
    return result


class CpeSnapshotTest(unittest.TestCase):
    def test_refresh_replay_and_source_version_guard(self):
        data = feeds(self.root)
        first = ingest(self.dest, data, "a" * 64)
        second = ingest(self.root / "new.sqlite", data, "a" * 64, previous=self.dest)
        self.assertEqual(first["snapshot"], second["snapshot"])
        before = self.dest.read_bytes()
        path, meta = data["dictionary"]
        data["dictionary"] = (
            path,
            meta.replace(b"2026-01-01T00:00:00Z", b"2025-01-01T00:00:00Z"),
        )
        with self.assertRaises(ValueError):
            ingest(self.root / "stale.sqlite", data, "a" * 64, previous=self.dest)
        self.assertEqual(self.dest.read_bytes(), before)

    def test_record_validation_and_deprecation(self):
        body = dict(
            cpeNameId=ID,
            cpeName=NAME,
            created="2026-01-01",
            lastModified="2026-01-01",
            deprecated=True,
            deprecatedBy=[dict(cpeNameId=MATCH, cpeName=NAME)],
        )
        parsed = record("dictionary", dict(cpe=body))
        self.assertEqual(parsed[-1], [(MATCH, NAME)])
        for invalid in [
            dict(body, cpeNameId="invalid"),
            dict(body, titles=[dict(title="x" * 9000)]),
            dict(body, deprecated="false"),
        ]:
            with self.subTest(invalid=invalid.keys()), self.assertRaises(ValueError):
                record("dictionary", dict(cpe=invalid))

    def test_lock_and_disk_budget(self):
        data = feeds(self.root)
        lock = self.dest.with_name(self.dest.name + ".lock")
        lock.touch()
        with self.assertRaises(FileExistsError):
            ingest(self.dest, data, "a" * 64)
        lock.unlink()
        with patch(
            "app.cpe_snapshot.shutil.disk_usage", return_value=SimpleNamespace(free=1)
        ):
            with self.assertRaises(ValueError):
                ingest(self.dest, data, "a" * 64)
        self.assertFalse(self.dest.exists())
        self.assertFalse(lock.exists())

    def test_match_conflicting_bounds_and_duplicate_json(self):
        from app.cpe_snapshot import strict_members

        body = dict(
            matchCriteriaId=MATCH,
            criteria=NAME,
            created="2026-01-01",
            lastModified="2026-01-01",
            status="Active",
            versionStartIncluding="1.0",
            versionStartExcluding="2.0",
        )
        with self.assertRaises(ValueError):
            record("match", dict(matchString=body))
        import io

        with self.assertRaises(ValueError):
            list(
                strict_members(
                    io.StringIO('{"products":[{"cpe":{"a":1,"a":2}}]}'), "products", {}
                )
            )

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dest = self.root / "snapshot.sqlite"

    def test_complete_index_and_immutable(self):
        data = feeds(self.root, duplicate=True)
        manifest = ingest(self.dest, data, "a" * 64, batch_size=1)
        self.assertTrue(manifest["complete"])
        self.assertEqual(
            manifest["counts"]["dictionary"], dict(parsed=2, unique=1, duplicates=1)
        )
        self.assertEqual(manifest["unresolved_links"], 0)
        with closing(sqlite3.connect(self.dest)) as db:
            plan = db.execute(
                "EXPLAIN QUERY PLAN SELECT * FROM records WHERE kind=? AND id=?",
                ("dictionary", ID),
            ).fetchall()
            self.assertIn("INDEX", str(plan))
        before = self.dest.read_bytes()
        with self.assertRaises(ValueError):
            ingest(self.dest, data, "a" * 64)
        self.assertEqual(self.dest.read_bytes(), before)

    def test_resume_after_commit(self):
        data = feeds(self.root)
        with self.assertRaises(InterruptedError):
            ingest(self.dest, data, "a" * 64, batch_size=1, interrupt_after=1)
        self.assertFalse(self.dest.exists())
        manifest = ingest(self.dest, data, "a" * 64, batch_size=1)
        self.assertEqual(manifest["counts"]["dictionary"]["unique"], 1)

    def test_changed_resume_rejected(self):
        data = feeds(self.root)
        with self.assertRaises(InterruptedError):
            ingest(self.dest, data, "a" * 64, batch_size=1, interrupt_after=1)
        with self.assertRaises(ValueError):
            ingest(self.dest, data, "b" * 64)

    def test_duplicate_conflict_and_orphan(self):
        data = feeds(self.root, duplicate=True, conflict=True)
        with self.assertRaises(ValueError):
            ingest(self.dest, data, "a" * 64)
        self.assertFalse(self.dest.exists())
        other = self.root / "other"
        other.mkdir()
        manifest = ingest(
            other / "snapshot.sqlite", feeds(other, orphan=True), "a" * 64
        )
        self.assertEqual(manifest["unresolved_links"], 1)

    def test_integrity(self):
        data = feeds(self.root)
        path, meta = data["dictionary"]
        data["dictionary"] = (path, meta.replace(b"sha256:", b"sha256:0"))
        with self.assertRaises(ValueError):
            ingest(self.dest, data, "a" * 64)
        data = feeds(self.root)
        data["dictionary"][0].write_bytes(b"truncated")
        with self.assertRaises(ValueError):
            ingest(self.dest, data, "a" * 64)

    def test_binding_rejects_malformed(self):
        for name in [
            "cpe:2.3:a:x",
            NAME + "\\",
            NAME.replace(":a:", ":invalid:"),
            NAME.replace(":service:", ":serv\\ice:"),
        ]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                cpe_fields(name)
