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


def acquire(directory, *, timeout=60):
    directory = Path(directory)
    require(
        0 < timeout <= 300 and not directory.exists(),
        "New acquisition directory required",
    )
    require(
        shutil.disk_usage(directory.parent).free >= RESERVE + 3 * MAX_EXPANDED,
        "Acquisition disk reserve",
    )
    directory.mkdir(mode=0o700)
    deadline = time.monotonic() + timeout
    feeds = {}
    # Check both META records before considering a large archive transfer.
    for kind, base in URLS.items():
        path = directory / (kind + ".meta")
        download(base + ".meta", path, 16384, deadline)
        meta = nvd_meta(path.read_bytes())
        require(
            meta["compressed_size"] <= MAX_COMPRESSED and meta["size"] <= MAX_EXPANDED,
            "Official feed exceeds local cap; no archive downloaded",
        )
        feeds[kind] = (directory / (kind + ".tar.gz"), path.read_bytes())
    for kind, (path, _) in feeds.items():
        download(URLS[kind] + ".tar.gz", path, MAX_COMPRESSED, deadline)
    (directory / "retrieval.json").write_text(
        json.dumps(
            {
                "retrieved_at": datetime.now(timezone.utc).isoformat(),
                "sources": {kind: base + ".tar.gz" for kind, base in URLS.items()},
                "transport": "direct_https_no_redirect",
            },
            sort_keys=True,
        )
        + "\n"
    )
    return feeds
