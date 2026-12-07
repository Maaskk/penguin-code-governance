"""Bounded, local source citations from immutable Git blobs; no target execution."""
import hashlib
import json
import re
import subprocess
from pathlib import PurePosixPath

MAX_BYTES = 256 * 1024
MAX_LINES = 80
MAX_LINE = 4096
OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


class EvidenceError(ValueError):
    pass


class GitEvidence:
    def __init__(self, checkout, commit):
        if not isinstance(commit, str) or not OID.fullmatch(commit):
            raise EvidenceError("Full commit ID required")
        self.checkout = str(checkout)
        self.commit = commit
        if self._git("cat-file", "-t", commit).strip() != b"commit":
            raise EvidenceError("Expected commit object")

    def _git(self, *args):
        try:
            return subprocess.check_output(
                ["git", "--no-replace-objects", "--literal-pathspecs", "-C",
                 self.checkout, *args], stderr=subprocess.DEVNULL, timeout=10)
        except (OSError, subprocess.SubprocessError) as exc:
            raise EvidenceError("Git evidence unavailable") from exc

    def lookup(self, path, start, end):
        if (not isinstance(path, str) or not path or len(path) > 1024 or
                any(ord(c) < 32 or ord(c) == 127 for c in path) or
                "\\" in path or any(p in ("", ".", "..") for p in path.split("/")) or
                PurePosixPath(path).is_absolute()):
            raise EvidenceError("Invalid repository-relative path")
        if (type(start) is not int or type(end) is not int or
                not 1 <= start <= end or end - start + 1 > MAX_LINES):
            raise EvidenceError("Invalid line range")
        entry = self._git("ls-tree", "-z", self.commit, "--", path)
        try:
            header, name = entry.removesuffix(b"\0").split(b"\t", 1)
            mode, kind, blob = header.decode("ascii").split()
        except (ValueError, UnicodeError) as exc:
            raise EvidenceError("Missing or ambiguous source") from exc
        if (name != path.encode("utf-8") or kind != "blob" or
                mode not in ("100644", "100755") or not OID.fullmatch(blob)):
            raise EvidenceError("Expected a regular tracked file")
        size = int(self._git("cat-file", "-s", blob))
        if size > MAX_BYTES:
            raise EvidenceError("Source exceeds size budget")
        raw = self._git("cat-file", "blob", blob)
        if len(raw) != size or b"\0" in raw:
            raise EvidenceError("Invalid text source")
        try:
            lines = raw.decode("utf-8").split("\n")
        except UnicodeError as exc:
            raise EvidenceError("Source is not UTF-8") from exc
        if lines[-1] == "":
            lines.pop()
        if end > len(lines):
            raise EvidenceError("Line range outside source")
        selected = lines[start-1:end]
        if any(len(line) > MAX_LINE for line in selected):
            raise EvidenceError("Source line exceeds size budget")
        citation = dict(commit=self.commit, path=path, blob=blob,
                        sha256=hashlib.sha256(raw).hexdigest(), start=start, end=end,
                        text="\n".join(selected))
        citation["id"] = hashlib.sha256(json.dumps(citation, sort_keys=True,
                                                  ensure_ascii=True).encode()).hexdigest()
        return citation

    def verify(self, citation):
        """Re-read bytes independently; identity does not establish semantic truth."""
        if not isinstance(citation, dict) or citation.get("commit") != self.commit:
            return False
        try:
            expected = self.lookup(citation["path"], citation["start"], citation["end"])
        except (KeyError, EvidenceError):
            return False
        return citation == expected
