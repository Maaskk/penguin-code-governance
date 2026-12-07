"""Local AST candidate discovery over a trusted bounded manifest, without labels."""
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile


def discover(folder, manifest):
    folder = Path(folder)
    if not 1 <= len(manifest) <= 100:
        raise ValueError("Source count outside discovery budget")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        paths = []
        names = set()
        for record in manifest:
            name = record["file"]
            if not re.fullmatch(r"[A-Za-z0-9_$.-]{1,200}\.java", name) or name in names:
                raise ValueError("Invalid source identity")
            names.add(name)
            path = folder / name
            if path.is_symlink() or not path.is_file():
                raise ValueError("Missing regular source")
            with path.open("rb") as stream:
                raw = stream.read(256 * 1024 + 1)
            if len(raw) > 256 * 1024 or hashlib.sha256(raw).hexdigest() != record["sha256"]:
                raise ValueError("Source digest or size mismatch")
            if b"\r" in raw.replace(b"\r\n", b"") or re.search(rb"\\u+[0-9a-fA-F]{4}", raw):
                raise ValueError("Unsupported source line encoding")
            target = root / name
            target.write_bytes(raw)
            paths.append(str(target))
        helper = Path(__file__).with_name("java") / "DiscoverDigest.java"
        subprocess.run(["javac", "-proc:none", "-d", tmp, str(helper)], check=True, capture_output=True, timeout=45)
        run = subprocess.run(["java", "-Xmx192m", "-cp", tmp, "DiscoverDigest", *paths],
                             check=True, capture_output=True, text=True, timeout=45)
        rows = []
        for raw in run.stdout.splitlines():
            name, line, status = raw.split("\t")
            if name not in names or not line.isdecimal() or int(line) < 1 or status not in (
                    "weak_literal", "outside_weak_list", "unresolved"):
                raise ValueError("Invalid discovery response")
            rows.append({"file": name, "line": int(line), "status": status})
        return sorted(rows, key=lambda r: (r["file"], r["line"], r["status"]))
