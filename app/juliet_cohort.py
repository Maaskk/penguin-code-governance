"""Stage the frozen Juliet Java 1.3 CWE-328 cohort, without executing code."""
import hashlib
from pathlib import Path, PurePosixPath
import zipfile

ARCHIVE_SHA256 = "d985f4177c2bcd7b03455a05c1c8f2e755f55c9eb250accd052f05f877347e60"
EXPECTED_FILES = 51
MAX_SOURCE = 256 * 1024


def stage(archive, destination):
    with Path(archive).open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != ARCHIVE_SHA256:
            raise ValueError("Juliet archive SHA-256 mismatch")
    with zipfile.ZipFile(archive) as bundle:
        selected = {}
        for member in bundle.infolist():
            name = PurePosixPath(member.filename).name
            if not name.startswith("CWE328_") or not name.endswith(".java"):
                continue
            if name in selected or member.file_size > MAX_SOURCE or member.is_dir():
                raise ValueError("Ambiguous or oversized source entry")
            selected[name] = member
        if len(selected) != EXPECTED_FILES:
            raise ValueError(f"Expected {EXPECTED_FILES} Java files, found {len(selected)}")
        dest = Path(destination)
        dest.mkdir(mode=0o755, exist_ok=False)
        manifest = []
        for name, member in sorted(selected.items()):
            with bundle.open(member) as stream:
                raw = stream.read(MAX_SOURCE + 1)
            if len(raw) != member.file_size or len(raw) > MAX_SOURCE:
                raise ValueError("Invalid source size")
            path = dest / name
            with path.open("xb") as out:
                out.write(raw)
            path.chmod(0o444)
            manifest.append({"file": name, "archive_path": member.filename,
                             "sha256": hashlib.sha256(raw).hexdigest()})
    return manifest
