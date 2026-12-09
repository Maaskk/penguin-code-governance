"""Read-only, exact CPE relationship lookup with a pinned sidecar file digest."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3

from .cpe_snapshot import cpe_fields, sha_file
from .vulnerability_catalog import require


class CpeLookup:
    def __init__(self, path, *, database_sha256, catalog_snapshot):
        self.path = Path(path)
        require(
            self.path.is_file() and not self.path.is_symlink(),
            "CPE snapshot unavailable",
        )
        require(
            sha_file(self.path) == database_sha256, "CPE snapshot file digest mismatch"
        )
        self.catalog_snapshot = catalog_snapshot

    def matches(self, cpe, *, limit=25, offset=0):
        cpe_fields(cpe)
        require(
            type(limit) is int
            and 1 <= limit <= 100
            and type(offset) is int
            and 0 <= offset <= 1000000,
            "Lookup bounds",
        )
        with closing(
            sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True)
        ) as db:
            manifest = json.loads(db.execute("SELECT body FROM manifest").fetchone()[0])
            require(
                manifest.get("complete") is True
                and manifest["catalog_snapshot"] == self.catalog_snapshot,
                "Incomplete or unrelated CPE snapshot",
            )
            clause = """FROM records d JOIN links l ON l.kind='match' AND l.target=d.id AND l.name=d.name
                      JOIN records m ON m.kind='match' AND m.id=l.owner
                      WHERE d.kind='dictionary' AND d.name=?"""
            total = db.execute("SELECT count(*) " + clause, (cpe,)).fetchone()[0]
            rows = db.execute(
                "SELECT d.body,m.body " + clause + " ORDER BY m.id LIMIT ? OFFSET ?",
                (cpe, limit, offset),
            )
            return dict(
                snapshot=manifest["snapshot"],
                catalog_snapshot=self.catalog_snapshot,
                total=total,
                items=[
                    dict(
                        dictionary=json.loads(d),
                        match=json.loads(m),
                        relationship="declared_exact_dictionary_id",
                    )
                    for d, m in rows
                ],
                applicability="not_assessed",
            )
