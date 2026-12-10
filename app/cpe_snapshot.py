"""Bounded CPE JSON 2.0 ingestion into an immutable catalog-linked sidecar."""

from contextlib import closing
from datetime import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import time
import uuid

from .cpe_profile import ResourceProfile
from .vulnerability_catalog import require
from .cpe_documents import feed_documents, document_records

PARSER = "cpe-json-2.0-subset-v1"
MAX_COMPRESSED = 64 * 1024**2
MAX_EXPANDED = 128 * 1024**2
RESERVE = 512 * 1024**2


def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def strict_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON field")
        result[key] = value
    return result


def encoded(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def stable_id(value):
    require(
        isinstance(value, str) and str(uuid.UUID(value)) == value.lower(),
        "Invalid CPE UUID",
    )
    return value.lower()


def bounded(value, limit=8192):
    require(isinstance(value, str) and 0 < len(value) <= limit, "Invalid CPE text")
    return value


def cpe_fields(name):
    """Parse formatted binding, preserving ANY, NA and escaped literals."""
    bounded(name, 2048)
    require(name.startswith("cpe:2.3:"), "Unsupported CPE binding")
    fields, current = [], ""
    escaped = False
    for char in name[8:]:
        if escaped:
            require(not char.isalnum(), "Invalid CPE escape")
            current += "\\" + char
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            fields.append(current)
            current = ""
        else:
            require(
                char.isascii() and (char.isalnum() or char in "._-*?"),
                "Invalid CPE literal",
            )
            current += char
    require(not escaped, "Trailing CPE escape")
    fields.append(current)
    require(len(fields) == 11 and all(fields), "Invalid CPE attributes")
    require(fields[0] in ("a", "o", "h", "*", "-"), "Invalid CPE part")
    return tuple(fields)


def record(kind, item, profile=None):
    profile = (profile or ResourceProfile()).validate()
    require(isinstance(item, dict), "Invalid CPE wrapper")
    body = item["cpe"] if kind == "dictionary" else item["matchString"]
    require(isinstance(body, dict), "Invalid CPE record")
    ident = stable_id(
        body["cpeNameId"] if kind == "dictionary" else body["matchCriteriaId"]
    )
    name = body["cpeName"] if kind == "dictionary" else body["criteria"]
    fields = cpe_fields(name)
    for key in ("created", "lastModified"):
        datetime.fromisoformat(body[key].replace("Z", "+00:00"))
    links = []
    if kind == "dictionary":
        require(type(body["deprecated"]) is bool, "Invalid deprecated flag")
        for replacement in body.get("deprecatedBy", []):
            replacement_name = bounded(replacement["cpeName"], 2048)
            cpe_fields(replacement_name)
            links.append((stable_id(replacement["cpeNameId"]), replacement_name))
        for title in body.get("titles", []):
            bounded(title["title"])
    else:
        require(body["status"] in ("Active", "Inactive"), "Invalid match status")
        for match in body.get("matches", []):
            linked_name = bounded(match["cpeName"], 2048)
            cpe_fields(linked_name)
            links.append((stable_id(match["cpeNameId"]), linked_name))
        for side in ("versionStart", "versionEnd"):
            require(
                not (side + "Including" in body and side + "Excluding" in body),
                "Conflicting version bounds",
            )
            for suffix in ("Including", "Excluding"):
                if side + suffix in body:
                    bounded(body[side + suffix], 256)
    raw = encoded(body)
    require(
        len(raw.encode()) <= profile.record_bytes and len(links) <= 10000,
        "CPE record budget",
    )
    return ident, name, fields, raw, links


def verify_input(path, meta, deadline, profile=None):
    profile = (profile or ResourceProfile()).validate()
    require(path.is_file() and not path.is_symlink(), "Feed must be a regular file")
    require(
        path.stat().st_size == meta["compressed_size"] <= profile.compressed_bytes,
        "Compressed feed budget or size",
    )
    require(meta["size"] <= profile.expanded_bytes, "Expanded feed budget")
    total, h = 0, hashlib.sha256()
    with gzip.open(path, "rb") as stream:
        while chunk := stream.read(65536):
            require(time.monotonic() <= deadline, "Feed deadline")
            total += len(chunk)
            require(total <= meta["size"], "Expanded size exceeds META")
            h.update(chunk)
    require(
        total == meta["size"] and h.hexdigest() == meta["sha256"],
        "Content META mismatch",
    )
    return sha_file(path)


def ingest(destination, feeds, catalog_snapshot, **options):
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    lock = destination.with_name(destination.name + ".lock")
    fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        return _ingest(destination, feeds, catalog_snapshot, **options)
    finally:
        os.close(fd)
        lock.unlink()


def _ingest(
    destination,
    feeds,
    catalog_snapshot,
    *,
    batch_size=None,
    timeout=None,
    interrupt_after=None,
    previous=None,
    profile=None,
):
    """Replay from start, skip committed identical rows; publication uses exclusive link."""
    profile = (profile or ResourceProfile()).validate()
    require(profile.hash_domain == "gzip_expanded", "CPE hash domain is unverified")
    batch_size = profile.transaction_rows if batch_size is None else batch_size
    timeout = profile.deadline_seconds if timeout is None else timeout
    destination = Path(destination)
    require(
        not destination.exists() and not destination.is_symlink(),
        "Snapshot destination exists",
    )
    require(
        0 < batch_size <= 1000 and 0 < timeout <= profile.deadline_seconds,
        "Invalid import budget",
    )
    require(
        len(catalog_snapshot) == 64
        and all(c in "0123456789abcdef" for c in catalog_snapshot),
        "Catalog identity",
    )
    require(set(feeds) == {"dictionary", "match"}, "Both CPE sources required")
    destination.parent.mkdir(parents=True, exist_ok=True)
    require(
        shutil.disk_usage(destination.parent).free
        >= profile.disk_requirement(
            previous_bytes=Path(previous).stat().st_size if previous else 0
        ),
        "Disk reserve",
    )
    deadline = time.monotonic() + timeout
    manifests = {}
    for kind, (path, raw_meta) in sorted(feeds.items()):
        from .cpe_acquisition import parse_metadata

        meta = parse_metadata(raw_meta)
        compressed_sha = verify_input(Path(path), meta, deadline, profile)
        manifests[kind] = dict(
            meta,
            compressed_sha256=compressed_sha,
            meta_sha256=hashlib.sha256(raw_meta).hexdigest(),
        )
    identity = dict(
        parser=PARSER,
        catalog_snapshot=catalog_snapshot,
        sources=manifests,
        resource_profile=profile.as_dict(),
    )
    prior_manifest = None
    if previous is not None:
        previous = Path(previous)
        require(
            previous.is_file() and not previous.is_symlink(),
            "Prior snapshot unavailable",
        )
        with closing(
            sqlite3.connect(previous.resolve().as_uri() + "?mode=ro", uri=True)
        ) as prior_db:
            require(
                prior_db.execute("PRAGMA integrity_check").fetchone() == ("ok",),
                "Prior snapshot corrupt",
            )
            prior_manifest = json.loads(
                prior_db.execute("SELECT body FROM manifest").fetchone()[0]
            )
        require(
            prior_manifest.get("complete") is True
            and prior_manifest["catalog_snapshot"] == catalog_snapshot,
            "Prior catalog identity mismatch",
        )
        for kind, meta in manifests.items():
            old = prior_manifest["sources"][kind]
            require(
                datetime.fromisoformat(meta["version"].replace("Z", "+00:00"))
                >= datetime.fromisoformat(old["version"].replace("Z", "+00:00")),
                "Feed version regression",
            )
            require(
                meta["version"] != old["version"] or meta["sha256"] == old["sha256"],
                "Changed content under unchanged feed version",
            )
    binding = hashlib.sha256(encoded(identity).encode()).hexdigest()
    staging = destination.with_name(destination.name + ".partial")
    require(not staging.is_symlink(), "Unsafe staging path")
    with closing(sqlite3.connect(staging)) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS manifest (binding TEXT PRIMARY KEY, body TEXT)"
        )
        prior = db.execute("SELECT binding FROM manifest").fetchall()
        require(not prior or prior == [(binding,)], "Changed resume input")
        db.execute(
            "INSERT OR IGNORE INTO manifest VALUES(?,?)", (binding, encoded(identity))
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS records(kind TEXT,id TEXT,name TEXT,vendor TEXT,product TEXT,body TEXT,PRIMARY KEY(kind,id))"
        )
        db.execute("CREATE INDEX IF NOT EXISTS cpe_name ON records(kind,name)")
        db.execute(
            "CREATE INDEX IF NOT EXISTS cpe_product ON records(kind,vendor,product)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS links(kind TEXT,owner TEXT,target TEXT,name TEXT,PRIMARY KEY(kind,owner,target))"
        )
        db.execute("CREATE INDEX IF NOT EXISTS cpe_target ON links(target)")
        db.commit()
        counts = {}
        for kind, (path, _) in sorted(feeds.items()):
            header, count = {}, 0
            key = "products" if kind == "dictionary" else "matchStrings"
            with feed_documents(
                path, max_member_bytes=profile.expanded_bytes
            ) as documents:
                for item in document_records(documents, key, header):
                    require(
                        time.monotonic() <= deadline
                        and count < profile.records_per_source,
                        "CPE import budget",
                    )
                    ident, name, fields, raw, links = record(kind, item, profile)
                    old = db.execute(
                        "SELECT body FROM records WHERE kind=? AND id=?", (kind, ident)
                    ).fetchone()
                    if old:
                        require(old[0] == raw, "Conflicting stable CPE ID")
                    else:
                        db.execute(
                            "INSERT INTO records VALUES(?,?,?,?,?,?)",
                            (kind, ident, name, fields[1], fields[2], raw),
                        )
                        db.executemany(
                            "INSERT INTO links VALUES(?,?,?,?)",
                            [(kind, ident, target, n) for target, n in links],
                        )
                    count += 1
                    if count % batch_size == 0:
                        db.commit()
                        if interrupt_after is not None and count >= interrupt_after:
                            raise InterruptedError(
                                "Authored interruption after committed batch"
                            )
            require(header.get("total") == count and count > 0, "Incomplete CPE feed")
            unique = db.execute(
                "SELECT count(*) FROM records WHERE kind=?", (kind,)
            ).fetchone()[0]
            counts[kind] = dict(parsed=count, unique=unique, duplicates=count - unique)
        unresolved = db.execute(
            "SELECT count(*) FROM links l LEFT JOIN records r ON r.kind='dictionary' AND r.id=l.target AND r.name=l.name WHERE r.id IS NULL"
        ).fetchone()[0]
        for kind, (path, _) in feeds.items():
            require(
                sha_file(path) == manifests[kind]["compressed_sha256"],
                "Source changed during import",
            )
        if prior_manifest:
            for kind, count in counts.items():
                require(
                    count["unique"] >= prior_manifest["counts"][kind]["unique"] * 0.8,
                    "Unexpected source shrinkage exceeds 20 percent",
                )
        identity.update(
            counts=counts, unresolved_links=unresolved, snapshot=binding, complete=True
        )
        db.execute("UPDATE manifest SET body=?", (encoded(identity),))
        db.commit()
        require(
            db.execute("PRAGMA integrity_check").fetchone() == ("ok",),
            "CPE integrity check",
        )
    os.link(staging, destination)
    staging.unlink()
    return identity


def strict_members(stream, key, metadata):
    """Use the shared streaming parser with strict nested JSON decoding."""
    from .bulk_intelligence import Stream

    reader = Stream(stream)
    reader.decoder = json.JSONDecoder(
        object_pairs_hook=strict_pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Non-finite JSON")),
    )
    reader.eat("{")
    seen = set()
    while reader.peek() != "}":
        name = reader.value()
        require(isinstance(name, str) and name not in seen, "Duplicate feed field")
        seen.add(name)
        reader.eat(":")
        if name == key:
            reader.eat("[")
            if reader.peek() != "]":
                while True:
                    yield reader.value()
                    if reader.peek() == "]":
                        break
                    reader.eat(",")
            reader.eat("]")
        else:
            metadata[name] = reader.value()
        if reader.peek() == "}":
            break
        reader.eat(",")
        require(reader.peek() != "}", "Trailing feed comma")
    reader.eat("}")
    require(key in seen and not reader.peek(), "Incomplete CPE document")
