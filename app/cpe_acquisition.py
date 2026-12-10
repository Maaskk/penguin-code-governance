"""Explicit bounded downloads from the two fixed NVD CPE feeds."""

from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import time
import urllib.request
from .bulk_intelligence import nvd_meta
from .cpe_snapshot import MAX_COMPRESSED, MAX_EXPANDED, RESERVE
from .vulnerability_catalog import require

URLS = {
    "dictionary": "https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0",
    "match": "https://nvd.nist.gov/feeds/json/cpematch/2.0/nvdcpematch-2.0",
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        raise ValueError("NVD redirect rejected")


def download(url, destination, maximum, deadline):
    require(
        url
        in {base + suffix for base in URLS.values() for suffix in (".meta", ".tar.gz")},
        "Unsupported source URL",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(
        url, headers={"User-Agent": "Penguin-intelligence-local/1"}
    )
    require(time.monotonic() < deadline, "Acquisition deadline")
    with opener.open(
        request, timeout=min(10, max(0.1, deadline - time.monotonic()))
    ) as response:
        require(
            response.status == 200 and response.geturl() == url,
            "Unexpected source response",
        )
        length = response.headers.get("Content-Length")
        require(length is None or int(length) <= maximum, "Source exceeds byte budget")
        with Path(destination).open("xb") as output:
            total = 0
            while chunk := response.read(65536):
                require(time.monotonic() < deadline, "Acquisition deadline")
                total += len(chunk)
                require(total <= maximum, "Source exceeds byte budget")
                output.write(chunk)


def acquire(directory, *, timeout=60, profile=None, allow_archive_download=False):
    from .cpe_profile import ResourceProfile

    require(
        allow_archive_download is True, "Explicit archive download consent required"
    )
    profile = (
        profile
        or ResourceProfile(source_mode="official_feed", hash_domain="unverified")
    ).validate()
    require(
        profile.source_mode == "official_feed"
        and profile.hash_domain == "gzip_expanded",
        "Official META hash domain has not been validated",
    )
    directory = Path(directory)
    require(
        0 < timeout <= profile.deadline_seconds and not directory.exists(),
        "New acquisition directory required",
    )
    require(
        shutil.disk_usage(directory.parent).free >= profile.disk_requirement(),
        "Acquisition disk reserve",
    )
    directory.mkdir(mode=0o700)
    deadline = time.monotonic() + timeout
    feeds = {}
    for kind, base in URLS.items():
        path = directory / (kind + ".meta")
        download(base + ".meta", path, 16384, deadline)
        meta = parse_metadata(path.read_bytes())
        require(
            meta["compressed_size"] <= profile.compressed_bytes
            and meta["size"] <= profile.expanded_bytes,
            "Official feed exceeds local cap; no archive downloaded",
        )
        feeds[kind] = (directory / (kind + ".tar.gz"), path.read_bytes())
    for kind, (path, _) in feeds.items():
        download(URLS[kind] + ".tar.gz", path, profile.compressed_bytes, deadline)
    (directory / "retrieval.json").write_text(
        json.dumps(
            dict(
                retrieved_at=datetime.now(timezone.utc).isoformat(),
                sources={kind: base + ".tar.gz" for kind, base in URLS.items()},
                transport="direct_https_no_redirect",
            )
        )
        + "\n"
    )
    return feeds


def parse_metadata(raw):
    require(len(raw) <= 16384, "META byte budget")
    fields = {}
    for line in raw.decode("ascii").splitlines():
        key, separator, value = line.partition(":")
        require(separator and key not in fields, "Invalid or duplicate META field")
        fields[key] = value.strip()
    size = int(fields["size"])
    compressed = int(fields["gzSize"])
    sha = fields["sha256"].lower()
    import re

    require(
        size > 0 and compressed > 0 and re.fullmatch(r"[a-f0-9]{64}", sha),
        "Invalid META size or digest",
    )
    datetime.fromisoformat(fields["lastModifiedDate"].replace("Z", "+00:00"))
    return dict(
        size=size,
        compressed_size=compressed,
        sha256=sha,
        version=fields["lastModifiedDate"],
        raw_fields=fields,
    )


def probe(directory, *, timeout=30, profile=None):
    from .cpe_profile import ResourceProfile

    profile = (
        profile
        or ResourceProfile(source_mode="official_feed", hash_domain="unverified")
    ).validate()
    directory = Path(directory)
    require(
        not directory.exists() and 0 < timeout <= 120,
        "New metadata probe directory required",
    )
    directory.mkdir(parents=True, mode=0o700)
    deadline = time.monotonic() + timeout
    sources = {}
    over_budget = False
    for kind, base in URLS.items():
        path = directory / (kind + ".meta")
        try:
            download(base + ".meta", path, 16384, deadline)
            meta = parse_metadata(path.read_bytes())
            oversized = (
                meta["compressed_size"] > profile.compressed_bytes
                or meta["size"] > profile.expanded_bytes
            )
            over_budget |= oversized
            sources[kind] = dict(
                meta,
                url=base + ".meta",
                meta_sha256=__import__("hashlib").sha256(path.read_bytes()).hexdigest(),
                status="over_budget" if oversized else "metadata_only",
            )
        except (OSError, ValueError, KeyError) as error:
            sources[kind] = dict(
                url=base + ".meta",
                meta_sha256=(
                    __import__("hashlib").sha256(path.read_bytes()).hexdigest()
                    if path.is_file()
                    else None
                ),
                status="unavailable",
                reason=type(error).__name__,
                message=str(error)[:240],
            )
    unavailable = any(row["status"] == "unavailable" for row in sources.values())
    report = dict(
        schema="appsec.cpe-source-preflight.v1",
        retrieved_at=datetime.now(timezone.utc).isoformat(),
        status=(
            "incomplete"
            if unavailable
            else "over_budget" if over_budget else "metadata_only"
        ),
        sources=sources,
        profile=profile.as_dict(),
        archive_downloads=0,
        upstream_hash_domain="not_validated",
        official_chunk_headers="not_observed",
    )
    if all("size" in row for row in sources.values()):
        report["required_storage_bytes"] = profile.disk_requirement(
            compressed_total=sum(row["compressed_size"] for row in sources.values()),
            expanded_total=sum(row["size"] for row in sources.values()),
        )
        report["disk_free_bytes"] = shutil.disk_usage(directory).free
        report["metadata_size_is_tar_aligned"] = {
            kind: row["size"] % 512 == 0 for kind, row in sources.items()
        }
    (directory / "probe.json").write_text(json.dumps(report, indent=2) + "\n")
    return report
