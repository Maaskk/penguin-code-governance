"""Public-boundary regressions for the independently proposed R3 vectors."""

import copy
import itertools
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from app.dependency_assessment import assess, verify
from app.snapshot_session import VerifiedDatabase
from test_intelligence_r2 import COMPONENT, SCOPE, SNAPSHOT, osv, nvd, mapping

AS_OF = "2026-12-10T00:00:00Z"


def receipt(rows, **context):
    return assess(COMPONENT, rows, SCOPE, SNAPSHOT, **context)


def database(root):
    path = root / "source.sqlite"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE fixture(value)")
    return path


class IdentityRegression(unittest.TestCase):
    def check(self, rows, count):
        value = receipt(rows)
        self.assertTrue(verify(value, COMPONENT, rows, SCOPE, SNAPSHOT))
        self.assertEqual(len(value["assessment"]["advisory_groups"]), count)
        self.assertEqual(
            len({g["id"] for g in value["assessment"]["advisory_groups"]}), count
        )
        self.assertTrue(value["assessment"]["review_required"])
        return value["assessment"]

    def test_I01_separator_collision(self):
        self.check(
            [
                dict(source="vendor:a", id="b", record={"id": "b"}),
                dict(source="vendor", id="a:b", record={"id": "a:b"}),
            ],
            2,
        )

    def test_I02_namespace_collision(self):
        row = osv("x_AUTHORED", matched=True)
        self.check([dict(source="OSV", id=row["id"], record={"id": row["id"]}), row], 2)

    def test_I03_permutation(self):
        rows = [
            osv(matched=True),
            nvd(),
            dict(source="a:b", id="c", record={"id": "c"}),
        ]
        sets = []
        for order in itertools.permutations(rows):
            value = self.check(list(order), 3)
            sets.append({(g["id"], g["status"]) for g in value["advisory_groups"]})
            self.assertEqual(value["aggregate"], "affected_range_match")
        self.assertTrue(all(s == sets[0] for s in sets))

    def test_I04_conflicting_duplicate(self):
        row = osv(matched=True)
        changed = copy.deepcopy(row)
        changed["record"]["summary"] = "different bytes"
        with self.assertRaises(ValueError):
            receipt([row, changed])

    def test_I05_multiple_aliases(self):
        self.check(
            [
                osv(aliases=["CVE-2026-1000", "CVE-2026-1001"]),
                nvd(),
                nvd("CVE-2026-1001"),
            ],
            3,
        )

    def test_malformed_aliases_do_not_prove_identity(self):
        for aliases in (None, {}, ["CVE-2026-1000", 1], "CVE-2026-1000"):
            self.check([osv(aliases=aliases), nvd()], 2)


class WithdrawalRegression(unittest.TestCase):
    def status(self, value=..., **context):
        row = osv(matched=True)
        if value is not ...:
            row["record"]["withdrawn"] = value
        result = receipt([row], **context)
        self.assertTrue(verify(result, COMPONENT, [row], SCOPE, SNAPSHOT, **context))
        return result["assessment"]["aggregate"]

    def test_W01_absent(self):
        self.assertEqual(self.status(), "affected_range_match")

    def test_W02_falsey(self):
        for value in (None, "", False, 0):
            with self.subTest(value=value):
                self.assertEqual(self.status(value), "unknown")

    def test_W03_naive(self):
        for value in (
            "2026-01-01",
            "2026-01-01T00:00:00",
            "20260101T000000Z",
            "2026-01-01 00:00:00Z",
        ):
            self.assertEqual(self.status(value), "unknown")

    def test_W04_aware(self):
        for value in ("2026-01-01T00:00:00Z", "2026-01-01T01:00:00+01:00"):
            self.assertEqual(self.status(value, as_of=AS_OF), "inactive_record")
        self.assertEqual(self.status("2026-01-01T00:00:00Z"), "unknown")

    def test_W05_future(self):
        self.assertEqual(self.status("2027-01-01T00:00:00Z", as_of=AS_OF), "unknown")

    def test_as_of_tamper_and_old_policy(self):
        rows = [osv(matched=True)]
        value = receipt(rows, as_of=AS_OF)
        self.assertFalse(
            verify(
                value, COMPONENT, rows, SCOPE, SNAPSHOT, as_of="2026-12-11T00:00:00Z"
            )
        )
        value["assessment"]["policy"] = "dependency-assessment-identity-v2"
        self.assertFalse(verify(value, COMPONENT, rows, SCOPE, SNAPSHOT, as_of=AS_OF))


class SnapshotRegression(unittest.TestCase):
    def test_S01_dangling_sidecar(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = database(Path(tmp))
            Path(str(path) + "-wal").symlink_to(Path(tmp) / "missing")
            with self.assertRaises(ValueError):
                VerifiedDatabase(path).__enter__()

    def test_S02_sidecar_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = database(Path(tmp))
            side = Path(str(path) + "-journal")
            side.mkdir()
            with self.assertRaises(ValueError):
                VerifiedDatabase(path).__enter__()
            side.rmdir()
            os.mkfifo(side)
            with self.assertRaises(ValueError):
                VerifiedDatabase(path).__enter__()

    def test_S03_sidecar_at_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = database(Path(tmp))
            session = VerifiedDatabase(path)
            with self.assertRaises(ValueError):
                with session:
                    session.db.execute("SELECT * FROM fixture").fetchall()
                    Path(str(path) + "-shm").symlink_to(Path(tmp) / "missing")
            self.assertIsNone(session.stream)
            self.assertIsNone(session.db)

    def test_S04_swap_before_connect(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = database(Path(tmp))
            other = Path(tmp) / "replacement.sqlite"
            with sqlite3.connect(other) as db:
                db.execute("CREATE TABLE another(value)")
            original = sqlite3.connect

            def swapped(*args, **kwargs):
                os.replace(other, path)
                return original(*args, **kwargs)

            session = VerifiedDatabase(path)
            with patch("app.snapshot_session.sqlite3.connect", side_effect=swapped):
                with self.assertRaises(ValueError):
                    session.__enter__()
            self.assertIsNone(session.stream)
            self.assertIsNone(session.db)

    def test_S05_sparse_budget_before_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "huge.sqlite"
            with path.open("wb") as stream:
                stream.truncate(1024 * 1024)
            with patch.object(
                VerifiedDatabase, "_digest", side_effect=AssertionError("must not hash")
            ):
                with self.assertRaises(ValueError):
                    VerifiedDatabase(path, max_bytes=1024).__enter__()

    def test_sparse_within_cap_and_invalid_header_before_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sparse.sqlite"
            with path.open("wb") as stream:
                stream.truncate(1024 * 1024)
            with patch.object(
                VerifiedDatabase, "_digest", side_effect=AssertionError("must not hash")
            ):
                with self.assertRaises(ValueError):
                    VerifiedDatabase(path).__enter__()
            path.write_bytes(b"x" * 1024)
            with patch.object(
                VerifiedDatabase, "_digest", side_effect=AssertionError("must not hash")
            ):
                with self.assertRaises(ValueError):
                    VerifiedDatabase(path).__enter__()

    def test_S06_cleanup(self):
        for failure in ("open", "query", "exit"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                path = database(Path(tmp))
                original = path.read_bytes()
                session = VerifiedDatabase(path)
                with self.assertRaises((ValueError, RuntimeError, sqlite3.Error)):
                    if failure == "open":
                        with patch(
                            "app.snapshot_session.sqlite3.connect",
                            side_effect=sqlite3.OperationalError("fixture"),
                        ):
                            session.__enter__()
                    else:
                        with session:
                            db = session.db
                            stream = session.stream
                            if failure == "query":
                                raise RuntimeError("fixture")
                            Path(str(path) + "-journal").mkdir()
                self.assertIsNone(session.stream)
                self.assertIsNone(session.db)
                self.assertEqual(path.read_bytes(), original)
                if failure != "open":
                    self.assertTrue(stream.closed)
                    with self.assertRaises(sqlite3.ProgrammingError):
                        db.execute("SELECT 1")

    def test_special_snapshot_rejected_without_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fifo"
            os.mkfifo(path)
            with patch(
                "app.snapshot_session.os.open",
                side_effect=AssertionError("must not open"),
            ):
                with self.assertRaises(ValueError):
                    VerifiedDatabase(path).__enter__()
