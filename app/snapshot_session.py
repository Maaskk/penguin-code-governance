"""Bind one bounded read batch to a verified SQLite file on a trusted local disk."""

import hashlib
import os
from pathlib import Path
import sqlite3
import stat

from .vulnerability_catalog import require


def fingerprint(value):
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


class VerifiedDatabase:
    """Hash once before and once after the batch, never once per row."""

    def __init__(self, path, *, expected_sha256=None):
        self.path = Path(path)
        self.expected_sha256 = expected_sha256
        self.db = None
        self.stream = None

    def _sidecars_absent(self):
        require(not self.path.is_symlink(), "Snapshot symlink rejected")
        require(
            not any(
                Path(str(self.path) + suffix).exists()
                for suffix in ("-wal", "-shm", "-journal")
            ),
            "Snapshot SQLite sidecar ambiguity",
        )

    def _digest(self):
        self.stream.seek(0)
        digest = hashlib.sha256()
        for chunk in iter(lambda: self.stream.read(1024 * 1024), b""):
            digest.update(chunk)
        return digest.hexdigest()

    def _check_identity(self):
        self._sidecars_absent()
        require(
            fingerprint(os.fstat(self.stream.fileno())) == self.identity
            and fingerprint(self.path.stat()) == self.identity,
            "Snapshot changed or replaced",
        )

    def __enter__(self):
        self._sidecars_absent()
        try:
            fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            self.stream = os.fdopen(fd, "rb")
            descriptor = os.fstat(fd)
            require(stat.S_ISREG(descriptor.st_mode), "Snapshot is not a regular file")
            self.identity = fingerprint(descriptor)
            self.sha256 = self._digest()
            self._check_identity()
            require(
                self.expected_sha256 is None or self.sha256 == self.expected_sha256,
                "Snapshot digest mismatch",
            )
            self.stream.seek(18)
            require(self.stream.read(2) == b"\x01\x01", "WAL-format snapshot rejected")
            self.db = sqlite3.connect(
                self.path.resolve().as_uri() + "?mode=ro&immutable=1",
                uri=True,
                timeout=5,
            )
            self.db.execute("PRAGMA query_only=ON")
            self.db.execute("BEGIN")
            self._check_identity()
            return self
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.db is not None:
            self.db.close()
            self.db = None
        if self.stream is not None:
            self.stream.close()
            self.stream = None

    def __exit__(self, kind, value, traceback):
        try:
            if kind is None:
                self._check_identity()
                require(
                    self._digest() == self.sha256, "Snapshot bytes changed during batch"
                )
                self._check_identity()
        finally:
            self.close()
        return False
