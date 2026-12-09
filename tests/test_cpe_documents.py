from contextlib import closing
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from app.cpe_documents import document_records, feed_documents
from app.cpe_snapshot import ingest
from test_cpe_snapshot import feeds


class CpeDocumentsTest(unittest.TestCase):
    def test_chunked_tar_and_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = feeds(root)
            for kind, (path, _) in list(data.items()):
                body = json.loads(gzip.decompress(path.read_bytes()))
                key = "products" if kind == "dictionary" else "matchStrings"
                body.update(startIndex=0, resultsPerPage=1)
                member = json.dumps(body).encode()
                tar = root / (kind + ".tar.gz")
                with tarfile.open(tar, "w:gz") as archive:
                    info = tarfile.TarInfo(kind + ".json")
                    info.size = len(member)
                    archive.addfile(info, io.BytesIO(member))
                raw = gzip.decompress(tar.read_bytes())
                meta = f"lastModifiedDate:2026-01-01T00:00:00Z\nsize:{len(raw)}\ngzSize:{tar.stat().st_size}\nsha256:{hashlib.sha256(raw).hexdigest()}".encode()
                data[kind] = (tar, meta)
            manifest = ingest(root / "snapshot.sqlite", data, "a" * 64)
            self.assertTrue(manifest["complete"])

    def test_traversal_symlink_and_duplicate_members(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, link in [
                ("../escape.json", False),
                ("/absolute.json", False),
                ("safe.json", True),
            ]:
                path = Path(tmp) / "bad.tar.gz"
                with tarfile.open(path, "w:gz") as archive:
                    info = tarfile.TarInfo(name)
                    if link:
                        info.type = tarfile.SYMTYPE
                        info.linkname = "outside"
                    archive.addfile(info)
                with feed_documents(path) as documents, self.assertRaises(ValueError):
                    list(documents)

    def test_missing_chunk_unknown_total(self):
        raw = json.dumps(
            dict(
                version="2.0",
                startIndex=1,
                resultsPerPage=1,
                totalResults=2,
                products=[{}],
            )
        )
        with self.assertRaises(ValueError):
            list(document_records(iter([io.StringIO(raw)]), "products", {}))
