"""Independently hashed tiny multi-member fixtures, never official source bytes."""

import gzip, hashlib, io, json, tarfile


def fixture(
    domain="expanded_tar", names=("chunk-0.json", "chunk-1.json"), headers=True
):
    raw_members = []
    descriptors = []
    buffer = io.BytesIO()
    for index, name in enumerate(names):
        h = dict(
            version="2.0", startIndex=index, resultsPerPage=1, totalResults=len(names)
        )
        document = dict(products=[dict(authored=index)])
        if headers:
            document.update(h)
        raw = json.dumps(document, sort_keys=True).encode()
        raw_members.append(raw)
        descriptors.append(
            dict(
                name=name,
                index=index,
                bytes=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(),
                header=h if headers else None,
            )
        )
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for row, raw in zip(descriptors, raw_members):
            info = tarfile.TarInfo(row["name"])
            info.size = len(raw)
            archive.addfile(info, io.BytesIO(raw))
    expanded = buffer.getvalue()
    compressed = gzip.compress(expanded, mtime=0)
    aggregate = expanded if domain == "expanded_tar" else b"".join(raw_members)
    manifest = dict(
        schema="appsec.feed-manifest.v1",
        source_mode="authored_fixture",
        source_id="fixture.cpe_dictionary",
        complete=True,
        compressed=dict(
            bytes=len(compressed), sha256=hashlib.sha256(compressed).hexdigest()
        ),
        expanded_tar=dict(
            bytes=len(expanded), sha256=hashlib.sha256(expanded).hexdigest()
        ),
        members=descriptors,
        aggregate=dict(
            domain=domain,
            bytes=len(aggregate),
            sha256=hashlib.sha256(aggregate).hexdigest(),
        ),
    )
    return manifest, compressed
