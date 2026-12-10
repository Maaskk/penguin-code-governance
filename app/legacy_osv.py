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
ECOSYSTEMS=("PyPI","npm","Maven","Go","crates.io","NuGet","Packagist","RubyGems")
URL="https://storage.googleapis.com/osv-vulnerabilities/all.zip"
MAX_ARCHIVE=4*1024**3
MAX_MEMBERS=2_000_000
MAX_RECORD=1024*1024
HASH=re.compile(r"[a-f0-9]{64}")


def source_digests(catalog):
    expected={SOURCE:URL}
    expected.update({"osv-ecosystem:"+name:
                     "https://storage.googleapis.com/osv-vulnerabilities/"+name+"/all.zip"
                     for name in ECOSYSTEMS})
    found={}
    with closing(catalog.connect()) as db:
        for name,body in db.execute("SELECT name,body FROM sources ORDER BY name"):
            if name not in expected:
                continue
            meta=json.loads(body)
            sha=meta.get("sha256")
            require(meta.get("name")==name and meta.get("kind")=="osv" and meta.get("url")==expected[name]
                    and isinstance(sha,str) and HASH.fullmatch(sha)
                    and meta.get("version")=="archive_sha256:"+sha,"Legacy OSV source receipt differs")
            found[name]=sha
    return found


def source_digest(catalog):
    found=source_digests(catalog)
    require(SOURCE in found,"Legacy global OSV source receipt missing")
    return found[SOURCE]


def candidate_digest(path):
    from .product_runtime import hashfile
    path=Path(path)
    require(not path.is_symlink() and path.is_file() and 0<path.stat().st_size<=MAX_ARCHIVE,
            "Retained OSV archive size/type")
    return hashfile(path)


def bind_archives(catalog,paths):
    """Match supplied bytes to a known source receipt, never guess source from name."""
    if isinstance(paths,(str,Path)):
        paths=[paths]
    require(isinstance(paths,(list,tuple)) and 0<len(paths)<=32,"Archive selection budget")
    sources=source_digests(catalog)
    require(sources,"No supported legacy OSV source receipts")
    bindings={}
    for path in paths:
        path=Path(path).absolute()
        sha=candidate_digest(path)
        matches=[name for name,digest in sources.items() if digest==sha]
        require(matches,"No matching OSV source receipt")
        for name in matches:
            bindings.setdefault(name,(path,sha))
    return bindings


def discover(catalog,root):
    """Historical global and CERT-FR shard layouts; no network or broad disk search."""
    from .workspace_recovery import private_dir
    root=private_dir(root)
    sources=source_digests(catalog)
    candidates=sorted(set(root.glob("product-b2-intelligence-*/raw/osv-all.zip"))|
                      set(root.glob("product-certfr-*/raw/osv-*.zip")))
    require(len(candidates)<=64,"Retained archive discovery budget")
    matched={}
    for path in candidates:
        if path.is_symlink() or path.parent.is_symlink() or path.parent.parent.is_symlink():
            continue
        if not path.is_file() or not 0<path.stat().st_size<=MAX_ARCHIVE:
            continue
        sha=candidate_digest(path)
        if sha in sources.values():
            matched.setdefault(sha,path)
    paths=list(matched.values())
    report={"catalog_osv_sources":sorted(sources),
            "candidate_archive_files":len(candidates),
            "matched_sources":sorted(name for name,sha in sources.items() if sha in matched),
            "missing_sources":sorted(name for name,sha in sources.items() if sha not in matched),
            "matched_archive_files":len(paths),"downloads":0}
    return paths,report


def file_identity(st):
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)


class RetainedArchive:
    def __init__(self,path,expected,*,source=SOURCE):
        self.source=source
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
        if row["source"]!=self.source or row["format"]!="osv" or body.get("withdrawn")!="":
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
