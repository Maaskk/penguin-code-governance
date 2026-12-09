"""Exact CPE lookup on a pinned immutable SQLite read session."""

import json
from pathlib import Path
from .cpe_snapshot import cpe_fields
from .snapshot_session import VerifiedDatabase
from .vulnerability_catalog import require


class CpeLookup:
    def __init__(self, path, *, database_sha256, catalog_snapshot):
        self.path = Path(path)
        self.database_sha256 = database_sha256
        self.catalog_snapshot = catalog_snapshot
        with VerifiedDatabase(self.path, expected_sha256=database_sha256) as session:
            self._manifest(session.db)

    def _manifest(self, db):
        row = db.execute("SELECT body FROM manifest").fetchone()
        require(row is not None, "CPE manifest missing")
        manifest = json.loads(row[0])
        require(
            manifest.get("complete") is True
            and manifest["catalog_snapshot"] == self.catalog_snapshot,
            "Incomplete or unrelated CPE snapshot",
        )
        return manifest

    def matches(self, cpe, *, limit=25, offset=0):
        cpe_fields(cpe)
        require(
            type(limit) is int
            and 1 <= limit <= 100
            and type(offset) is int
            and 0 <= offset <= 1000000,
            "Lookup bounds",
        )
        with VerifiedDatabase(
            self.path, expected_sha256=self.database_sha256
        ) as session:
            manifest = self._manifest(session.db)
            clause = """FROM records d JOIN links l ON l.kind='match' AND l.target=d.id AND l.name=d.name
                      JOIN records m ON m.kind='match' AND m.id=l.owner
                      WHERE d.kind='dictionary' AND d.name=?"""
            total = session.db.execute("SELECT count(*) " + clause, (cpe,)).fetchone()[
                0
            ]
            rows = session.db.execute(
                "SELECT d.body,m.body " + clause + " ORDER BY m.id LIMIT ? OFFSET ?",
                (cpe, limit, offset),
            )
            result = dict(
                snapshot=manifest["snapshot"],
                catalog_snapshot=self.catalog_snapshot,
                database_sha256=session.sha256,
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
        return result
