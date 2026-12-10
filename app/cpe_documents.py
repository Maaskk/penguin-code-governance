"""Archive document validation without filesystem extraction."""

from contextlib import contextmanager
from contextlib import closing
import codecs
import gzip
import io
from pathlib import PurePosixPath
import tarfile
from .vulnerability_catalog import require


@contextmanager
def feed_documents(path, *, max_member_bytes=128 * 1024**2):
    if str(path).endswith(".tar.gz"):
        with gzip.open(path, "rb") as expanded, tarfile.open(
            fileobj=expanded, mode="r|"
        ) as archive:

            def members():
                seen = set()
                for member in archive:
                    name = PurePosixPath(member.name)
                    require(
                        member.isfile()
                        and not name.is_absolute()
                        and ".." not in name.parts
                        and "\\" not in member.name,
                        "Unsafe CPE archive member",
                    )
                    require(
                        str(name) not in seen and len(seen) < 10000,
                        "Duplicate or excessive archive member",
                    )
                    seen.add(str(name))
                    require(
                        member.name.endswith(".json")
                        and 0 < member.size <= max_member_bytes,
                        "Unsupported CPE archive member",
                    )
                    raw = archive.extractfile(member)
                    with closing(raw):
                        yield codecs.getreader("utf-8")(raw)

                # tarfile stops at the first zero header. Consume the second EOF
                # block and all padding, rejecting hidden concatenated archives/junk.
                trailing = 0
                while chunk := archive.fileobj.read(65536):
                    require(not any(chunk), "Nonzero trailing archive bytes")
                    trailing += len(chunk)
                require(trailing >= 512, "Incomplete archive end marker")

            yield members()
    else:
        with gzip.open(path, "rt", encoding="utf-8") as stream:
            yield iter([stream])


def document_records(documents, key, summary):
    from .cpe_snapshot import strict_members

    total = 0
    expected = None
    for stream in documents:
        header = {}
        count = 0
        for row in strict_members(stream, key, header):
            count += 1
            yield row
        require(header.get("version") == "2.0", "Unsupported CPE feed version")
        if "startIndex" in header:
            require(
                type(header["startIndex"]) is int and header["startIndex"] == total,
                "Noncontiguous CPE chunks",
            )
            require(
                type(header.get("resultsPerPage")) is int
                and header["resultsPerPage"] == count,
                "Invalid page count",
            )
            declared = header.get("totalResults")
            require(
                type(declared) is int and declared >= total + count, "Invalid CPE total"
            )
            if expected is None:
                expected = declared
            require(expected == declared, "Inconsistent CPE chunks")
        else:
            require(
                total == 0 and header.get("totalResults") == count,
                "Missing CPE chunk offsets",
            )
            expected = count
        total += count
    require(total > 0 and total == expected, "Incomplete CPE chunk sequence")
    summary["total"] = total
