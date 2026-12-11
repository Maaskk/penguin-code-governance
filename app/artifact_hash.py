"""Streaming SHA-256 for pinned artifacts on Python 3.10 and later."""
import hashlib
from pathlib import Path


def file_digest(path):
    checksum = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            checksum.update(block)
    return checksum.hexdigest()
