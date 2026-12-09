"""Private SQLite workspace backup and restore-to-new-file only.

SQLite's online backup API captures a consistent database including committed WAL
data. This is not a filesystem volume backup, encryption, or automatic rollback.
A trusted local operator owns the input/output directories and all bytes.
"""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile
import time

SCHEMA = "appsec.workspace-backup.v1"
MAX_DB = 512 * 1024 * 1024
MAX_MANIFEST = 64 * 1024
CORE = {"reports", "events", "users", "scopes"}
OPTIONAL = {"product_reviews", "pr_reviews", "pr_currentness", "pipelines", "submissions"}
HASH = re.compile(r"[0-9a-f]{64}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def private_dir(path):
    p = Path(path).absolute()
    require(p.is_dir() and not p.is_symlink() and not p.stat().st_mode & 0o077,
            "Private directory required")
    return p.resolve()


def private_file(path, limit=MAX_DB):
    p = Path(path).absolute()
    private_dir(p.parent)
    require(p.is_file() and not p.is_symlink() and not p.stat().st_mode & 0o077
            and 0 < p.stat().st_size <= limit, "Bounded private regular file required")
    return p


def connect_read(path):
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    return db


def inspect(path):
    p = private_file(path)
    with closing(connect_read(p)) as db:
        db.execute("BEGIN")
        require(db.execute("PRAGMA integrity_check(1)").fetchone() == ("ok",),
                "SQLite integrity check failed")
        require(not db.execute("PRAGMA foreign_key_check").fetchone(),
                "SQLite foreign key check failed")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        require(CORE <= tables, "Workspace tables missing")
        counts = {t: db.execute("SELECT count(*) FROM " + t).fetchone()[0]
                  for t in sorted((CORE | OPTIONAL) & tables)}
        require(not db.execute("SELECT 1 FROM scopes s LEFT JOIN users u ON s.name=u.name WHERE u.name IS NULL LIMIT 1").fetchone(),
                "Orphan account scope")
        if "product_reviews" in tables:
            require(not db.execute("SELECT 1 FROM product_reviews p LEFT JOIN reports r ON p.run=r.id WHERE r.id IS NULL LIMIT 1").fetchone(),
                    "Orphan product review")
        if "pr_reviews" in tables:
            require(not db.execute("""SELECT 1 FROM pr_reviews p
                LEFT JOIN reports a ON p.ordinary_run=a.id
                LEFT JOIN reports b ON p.restricted_run=b.id
                WHERE a.id IS NULL OR b.id IS NULL LIMIT 1""").fetchone(),
                    "Orphan PR review")
        if "pr_currentness" in tables:
            require("pr_reviews" in tables and not db.execute(
                "SELECT 1 FROM pr_currentness c LEFT JOIN pr_reviews p ON c.pr_review=p.id "
                "WHERE p.id IS NULL LIMIT 1").fetchone(), "Orphan PR currentness receipt")
        require(not db.execute("SELECT 1 FROM events e LEFT JOIN reports r ON e.run=r.id "
                               "WHERE r.id IS NULL LIMIT 1").fetchone(), "Orphan review event")
        if "submissions" in tables:
            require(not db.execute("SELECT 1 FROM submissions s LEFT JOIN reports r ON s.run=r.id "
                                   "WHERE r.id IS NULL LIMIT 1").fetchone(), "Orphan submission")
            require(not db.execute("SELECT 1 FROM submissions s WHERE NOT EXISTS "
                                   "(SELECT 1 FROM events e WHERE e.run=s.run AND e.finding=s.finding "
                                   "AND e.kind='submitted') LIMIT 1").fetchone(), "Submission event missing")
        return {"table_counts": counts, "table_count": len(tables), "integrity": "ok"}


def file_identity(path):
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            size += len(chunk)
            require(size <= MAX_DB, "Database exceeds byte budget")
            h.update(chunk)
    return {"sha256": h.hexdigest(), "bytes": size}


def sync_file(path):
    with path.open("rb") as f:
        os.fsync(f.fileno())


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def temp_file(folder):
    fd, name = tempfile.mkstemp(prefix=".workspace-", dir=folder)
    os.close(fd)
    return Path(name)


def backup(source, directory):
    source = private_file(source)
    parent = private_dir(Path(directory).absolute().parent)
    directory = parent / Path(directory).name
    # A new directory is the reservation. A crash before manifest publication
    # leaves an incomplete backup which cannot be restored.
    require(source.parent != directory, "Backup cannot be source directory")
    directory.mkdir(mode=0o700)
    tmp = temp_file(directory)
    try:
        with closing(connect_read(source)) as src, closing(sqlite3.connect(tmp, timeout=5)) as dst:
            pages = src.execute("PRAGMA page_count").fetchone()[0]
            page_size = src.execute("PRAGMA page_size").fetchone()[0]
            require(0 < pages * page_size <= MAX_DB, "Source exceeds database budget")
            require(shutil.disk_usage(directory).free >= pages * page_size + 16 * 1024 * 1024,
                    "Insufficient backup disk space")
            deadline = time.monotonic() + 120
            def progress(status, remaining, total):
                require(total * page_size <= MAX_DB and time.monotonic() < deadline,
                        "Backup resource budget exceeded")
            src.backup(dst, pages=128, progress=progress, sleep=0.05)
            require(dst.execute("PRAGMA journal_mode=DELETE").fetchone()[0].lower() == "delete",
                    "Standalone backup journal mode required")
        details = inspect(tmp)
        identity = file_identity(tmp)
        sync_file(tmp)
        final = directory / "workspace.sqlite"
        os.link(tmp, final)
        tmp.unlink()
        manifest = {"schema": SCHEMA, "database": identity, **details,
                    "private_data": True, "production_approved": False}
        m = temp_file(directory)
        try:
            m.write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")
            sync_file(m)
            os.link(m, directory / "manifest.json")
        finally:
            m.unlink(missing_ok=True)
        sync_dir(directory)
        sync_dir(parent)
        return manifest
    finally:
        tmp.unlink(missing_ok=True)


def verify(directory):
    folder = private_dir(directory)
    require({p.name for p in folder.iterdir()} == {"workspace.sqlite", "manifest.json"},
            "Incomplete or unexpected backup files")
    db = private_file(folder / "workspace.sqlite")
    m = private_file(folder / "manifest.json", MAX_MANIFEST)
    with m.open("rb") as f:
        raw = f.read(MAX_MANIFEST + 1)
    require(len(raw) <= MAX_MANIFEST, "Manifest exceeds budget")
    manifest = json.loads(raw)
    require(isinstance(manifest, dict) and manifest.get("schema") == SCHEMA
            and manifest.get("private_data") is True and manifest.get("production_approved") is False
            and set(manifest) == {"schema", "database", "table_counts", "table_count", "integrity",
                                  "private_data", "production_approved"}, "Invalid backup manifest")
    require(manifest["database"] == file_identity(db), "Backup bytes changed")
    require({k: manifest[k] for k in ("table_counts", "table_count", "integrity")} == inspect(db),
            "Backup inventory changed")
    return manifest


def restore(directory, destination):
    manifest = verify(directory)
    parent = private_dir(Path(destination).absolute().parent)
    destination = parent / Path(destination).name
    require(not destination.exists() and not destination.is_symlink(), "Restore destination already exists")
    require(not any((parent / (destination.name + s)).exists() or
                    (parent / (destination.name + s)).is_symlink() for s in ("-wal", "-shm", "-journal")),
            "Restore destination has SQLite sidecars")
    require(shutil.disk_usage(parent).free >= manifest["database"]["bytes"] + 16 * 1024 * 1024,
            "Insufficient restore disk space")
    tmp = temp_file(parent)
    try:
        with (private_dir(directory) / "workspace.sqlite").open("rb") as src, tmp.open("wb") as dst:
            total = 0
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                total += len(chunk)
                require(total <= manifest["database"]["bytes"], "Backup changed during restore")
                dst.write(chunk)
        require(file_identity(tmp) == manifest["database"], "Restored bytes differ")
        require(inspect(tmp) == {k: manifest[k] for k in ("table_counts", "table_count", "integrity")},
                "Restored inventory differs")
        sync_file(tmp)
        # Hard link publishes the complete file without replacing an existing DB.
        os.link(tmp, destination)
        sync_dir(parent)
        return {"schema": "appsec.workspace-restore.v1", "status": "restored_new_database",
                "database": manifest["database"], "table_counts": manifest["table_counts"],
                "integrity": "ok", "overwritten": False, "production_approved": False}
    finally:
        tmp.unlink(missing_ok=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    s = p.add_subparsers(dest="action", required=True)
    b = s.add_parser("backup")
    b.add_argument("--source", type=Path, required=True)
    b.add_argument("--directory", type=Path, required=True)
    v = s.add_parser("verify")
    v.add_argument("--directory", type=Path, required=True)
    r = s.add_parser("restore")
    r.add_argument("--directory", type=Path, required=True)
    r.add_argument("--destination", type=Path, required=True)
    for sub in (b, r):
        sub.add_argument("--private-data-consent", action="store_true", required=True)
    a = p.parse_args()
    os.umask(0o077)
    try:
        result = (backup(a.source, a.directory) if a.action == "backup" else
                  restore(a.directory, a.destination) if a.action == "restore" else verify(a.directory))
    except (OSError, ValueError, sqlite3.Error, KeyError, TypeError) as exc:
        print(json.dumps({"status": "incomplete", "reason": type(exc).__name__,
                          "production_approved": False}))
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
