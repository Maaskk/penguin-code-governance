"""Reviewed ceilings for bounded fixture and metadata-first CPE processing."""

from dataclasses import dataclass, asdict
from .vulnerability_catalog import require


@dataclass(frozen=True)
class ResourceProfile:
    compressed_bytes: int = 64 * 1024**2
    expanded_bytes: int = 128 * 1024**2
    record_bytes: int = 1024**2
    records_per_source: int = 1000000
    transaction_rows: int = 100
    deadline_seconds: int = 120
    reserve_bytes: int = 512 * 1024**2
    hash_domain: str = "gzip_expanded"
    source_mode: str = "authored_fixture"
    integrity_evidence_ref: str | None = None

    def validate(self):
        ceilings = dict(
            compressed_bytes=2 * 1024**3,
            expanded_bytes=16 * 1024**3,
            record_bytes=16 * 1024**2,
            records_per_source=20000000,
            transaction_rows=1000,
            deadline_seconds=3600,
            reserve_bytes=64 * 1024**3,
        )
        for key, maximum in ceilings.items():
            value = getattr(self, key)
            require(
                type(value) is int and 0 < value <= maximum,
                "Resource profile ceiling: " + key,
            )
        require(self.reserve_bytes >= 512 * 1024**2, "Resource reserve too small")
        require(
            self.record_bytes <= self.expanded_bytes,
            "Record budget exceeds feed budget",
        )
        require(
            self.hash_domain in ("gzip_expanded", "unverified"),
            "Unknown META hash domain",
        )
        require(
            self.source_mode in ("authored_fixture", "official_feed"),
            "Unknown source mode",
        )
        if self.source_mode == "official_feed" and self.hash_domain != "unverified":
            require(
                isinstance(self.integrity_evidence_ref, str)
                and 0 < len(self.integrity_evidence_ref) <= 2048,
                "Official integrity interpretation requires reviewed evidence",
            )
        return self

    def disk_requirement(
        self, previous_bytes=0, compressed_total=None, expanded_total=None
    ):
        self.validate()
        compressed = (
            2 * self.compressed_bytes if compressed_total is None else compressed_total
        )
        expanded = 2 * self.expanded_bytes if expanded_total is None else expanded_total
        # Input archives + projected tables/indexes/journal + preserved old snapshot + reserve.
        return self.reserve_bytes + compressed + 4 * expanded + previous_bytes

    def as_dict(self):
        return asdict(self.validate())
