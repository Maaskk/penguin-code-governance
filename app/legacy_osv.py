"""Recover the absence of a withdrawal field from an exact retained OSV archive.

The historical bulk importer projected a missing field to an empty string.
Only the bound original record can distinguish absence from malformed data.
No catalog mutation, extraction, network access or global timestamp relaxation.
"""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import zipfile

from .vulnerability_catalog import canonical,require
from .cpe_snapshot import strict_pairs

SOURCE="osv-bulk"
URL="https://storage.googleapis.com/osv-vulnerabilities/all.zip"
MAX_ARCHIVE=4*1024**3
MAX_MEMBERS=2_000_000
MAX_RECORD=1024*1024
HASH=re.compile(r"[a-f0-9]{64}")


def source_digest(catalog):
    with closing(catalog.connect()) as db:
        row=db.execute("SELECT body FROM sources WHERE name=?",(SOURCE,)).fetchone()
        require(row is not None,"Legacy OSV source receipt missing")
        meta=json.loads(row[0])
        sha=meta.get("sha256")
        require(meta.get("name")==SOURCE and meta.get("kind")=="osv" and meta.get("url")==URL
                and isinstance(sha,str) and HASH.fullmatch(sha)
                and meta.get("version")=="archive_sha256:"+sha,"Legacy OSV source receipt differs")
        return sha


def file_identity(st):
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)


class RetainedArchive:
    def __init__(self,path,expected):
        self.path=Path(path).absolute()
        self.expected=expected
        self.stream=self.zip=None
        self.index={}
        self.checked=0

    def _same(self):
        require(not self.path.is_symlink() and file_identity(self.path.lstat())==self.identity
                and file_identity(os.fstat(self.stream.fileno()))==self.identity,"OSV archive changed")

    def __enter__(self):
        require(isinstance(self.expected,str) and HASH.fullmatch(self.expected),"Archive digest required")
        try:
            st=self.path.lstat()
            require(stat.S_ISREG(st.st_mode) and 0<st.st_size<=MAX_ARCHIVE,"Archive size/type")
            fd=os.open(self.path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
            self.stream=os.fdopen(fd,"rb")
            self.identity=file_identity(st)
            self._same()
            digest=hashlib.sha256()
            for chunk in iter(lambda:self.stream.read(1024*1024),b""):
                digest.update(chunk)
            require(digest.hexdigest()==self.expected,"Retained archive digest differs")
            self._same()
            self.stream.seek(0)
            self.zip=zipfile.ZipFile(self.stream)
            require(len(self.zip.infolist())<=MAX_MEMBERS,"Archive inventory budget")
            for item in self.zip.infolist():
                name=item.filename.rsplit("/",1)[-1]
                if not item.is_dir() and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,159}\.json",name):
                    self.index.setdefault(name[:-5],[]).append(item)
            return self
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.zip is not None:
            self.zip.close()
        if self.stream is not None:
            self.stream.close()
        self.index.clear()

    def __exit__(self,kind,value,tb):
        try:
            if kind is None:
                self._same()
        finally:
            self.close()
        return False

    def recover(self,row):
        body=row["record"]
        if row["source"]!=SOURCE or row["format"]!="osv" or body.get("withdrawn")!="":
            return row,"not_candidate"
        raw_hash=body.get("record_sha256")
        require(isinstance(raw_hash,str) and HASH.fullmatch(raw_hash),"Missing imported OSV record digest")
        members=self.index.get(row["id"],[])
        require(0<len(members)<=32,"Retained OSV record missing or ambiguous")
        raw=None
        for member in members:
            require(0<member.file_size<=MAX_RECORD,"Retained OSV member budget")
            candidate=json.loads(self.zip.read(member),object_pairs_hook=strict_pairs,
                                 parse_constant=lambda _:(_ for _ in ()).throw(ValueError("Nonfinite JSON")))
            require(isinstance(candidate,dict) and candidate.get("id")==row["id"]
                    and hashlib.sha256(canonical(candidate).encode()).hexdigest()==raw_hash,
                    "Retained OSV record digest differs")
            raw=candidate
        self.checked+=1
        if "withdrawn" in raw:
            return row,"explicit_withdrawal_preserved"
        require(body.get("affected_retained") is True
                and body.get("affected")==body.get("affected_packages")==raw.get("affected")
                and body.get("aliases")==sorted(set(raw.get("aliases",[])))
                and body.get("modified")==raw.get("modified"),
                "Retained OSV projection differs")
        normalized=dict(body)
        del normalized["withdrawn"]
        provenance=dict(row["provenance"],legacy_projection_sha256=hashlib.sha256(canonical(body).encode()).hexdigest(),
                        retained_archive_sha256=self.expected,retained_record_sha256=raw_hash,
                        normalization="verified_absent_withdrawal_v1")
        return dict(row,record=normalized,provenance=provenance),"verified_absent"
