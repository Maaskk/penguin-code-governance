"""Bound a finite read batch to a verified SQLite path on a trusted immutable disk.

SQLite opens a path, not our hashing descriptor. Identity checks detect ordinary
replacement races; this does not promise descriptor-bound reads or defeat a
privileged filesystem that swaps files and restores identities between checks.
"""

import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
import time

MAX_SNAPSHOT_BYTES = 16 * 1024**3


class SnapshotError(ValueError):
    """Bounded local snapshot rejected before use/publication."""


def check(condition, reason):
    if not condition:
        raise SnapshotError(reason)


def fingerprint(value):
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_mtime_ns,
        # Windows Python path/descriptor ctime fields can have different meanings.
        value.st_ctime_ns if os.name != "nt" else None,
    )


class VerifiedDatabase:
    """Exactly two whole-file hash passes per successful bounded batch."""

    def __init__(self, path, *, expected_sha256=None, max_bytes=MAX_SNAPSHOT_BYTES):
        self.path = Path(path).absolute()
        check(
            type(max_bytes) is int and 0 < max_bytes <= MAX_SNAPSHOT_BYTES,
            "Snapshot size profile invalid",
        )
        check(
            expected_sha256 is None
            or (
                isinstance(expected_sha256, str)
                and re.fullmatch("[a-f0-9]{64}", expected_sha256)
            ),
            "Snapshot digest invalid",
        )
        self.max_bytes = max_bytes
        self.expected_sha256 = expected_sha256
        self.db = self.stream = None
        self.hash_pass_seconds = []

    def _sidecars_absent(self):
        check(not self.path.is_symlink(), "Snapshot symlink rejected")
        for suffix in ("-wal", "-shm", "-journal"):
            try:
                Path(str(self.path) + suffix).lstat()
            except FileNotFoundError:
                continue
            raise SnapshotError("Snapshot SQLite sidecar entry rejected")

    def _digest(self):
        started = time.perf_counter()
        self.stream.seek(0)
        digest = hashlib.sha256()
        for chunk in iter(lambda: self.stream.read(1024 * 1024), b""):
            digest.update(chunk)
        self.hash_pass_seconds.append(time.perf_counter() - started)
        return digest.hexdigest()

    def _check_identity(self):
        self._sidecars_absent()
        check(
            fingerprint(os.fstat(self.stream.fileno())) == self.identity
            and fingerprint(self.path.lstat()) == self.identity,
            "Snapshot changed or replaced",
        )

    def __enter__(self):
        check(self.db is None and self.stream is None, "Snapshot session already open")
        try:
            self._sidecars_absent()
            entry = self.path.lstat()
            check(stat.S_ISREG(entry.st_mode), "Snapshot is not a regular file")
            check(0 < entry.st_size <= self.max_bytes, "Snapshot size budget exceeded")
            check(
                not hasattr(entry, "st_blocks")
                or entry.st_blocks * 512 >= entry.st_size,
                "Sparse snapshot rejected",
            )
            fd = os.open(
                self.path,
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0),
            )
            try:
                self.stream = os.fdopen(fd, "rb")
            except BaseException:
                os.close(fd)
                raise
            descriptor = os.fstat(self.stream.fileno())
            check(stat.S_ISREG(descriptor.st_mode), "Snapshot is not a regular file")
            check(
                fingerprint(entry) == fingerprint(descriptor),
                "Snapshot replaced before open",
            )
            check(
                0 < descriptor.st_size <= self.max_bytes,
                "Snapshot size budget exceeded",
            )
            self.identity = fingerprint(descriptor)
            self.stream.seek(0)
            check(
                self.stream.read(16) == b"SQLite format 3\x00",
                "Invalid SQLite snapshot header",
            )
            self.stream.seek(18)
            check(self.stream.read(2) == b"\x01\x01", "WAL-format snapshot rejected")
            self.sha256 = self._digest()
            self._check_identity()
            check(
                self.expected_sha256 is None or self.sha256 == self.expected_sha256,
                "Snapshot digest mismatch",
            )
            self.stream.seek(18)
            check(self.stream.read(2) == b"\x01\x01", "WAL-format snapshot rejected")
            self._check_identity()
            self.db = sqlite3.connect(
                self.path.as_uri() + "?mode=ro&immutable=1", uri=True, timeout=5
            )
            self._check_identity()  # before the first SQLite query, including PRAGMAs
            self.db.execute("PRAGMA query_only=ON")
            self.db.execute("BEGIN")
            self._check_identity()
            return self
        except BaseException:
            self.close()
            raise

    def close(self):
        db, stream = self.db, self.stream
        self.db = self.stream = None
        try:
            if db is not None:
                db.close()
        finally:
            if stream is not None:
                stream.close()

    def __exit__(self, kind, value, traceback):
        try:
            if kind is None:
                self._check_identity()
                check(
                    self._digest() == self.sha256, "Snapshot bytes changed during batch"
                )
                self._check_identity()
        finally:
            self.close()
        return False
