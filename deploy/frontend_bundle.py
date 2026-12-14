"""Load a digest-bound React bundle without serving arbitrary files."""
import hashlib
import json
import os
import re
import sys
from functools import lru_cache
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

router = APIRouter()
PREFIX = "/workspace/app"
MANIFEST = "asset-manifest.json"
SHA = re.compile(r"[a-f0-9]{64}")
ASSET = re.compile(r"assets/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,199}\.(?:js|css|woff2?|png)")
SLUG = r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,199}"
NESTED = re.compile(rf"repositories/{SLUG}/{SLUG}|runs/{SLUG}(?:/(?:cases|jobs)/{SLUG})?|pull-requests/{SLUG}|integrations/tools/{SLUG}")
PAGES = set("overview inbox repositories scans activity pull-requests agents intelligence dependencies research reports integrations integrations/hosted-runs policy settings login sign-up accept-invite forgot-password reset-password audits/new account settings/team".split())
TYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css",
         ".woff2": "font/woff2", ".woff": "font/woff", ".png": "image/png"}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
       "connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
MAX_BYTES = 12 * 1024 * 1024


def digest(content):
    return hashlib.sha256(content).hexdigest()


def bundle_files(root):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Bundle directory is unavailable")
    names = {p.name for p in root.iterdir()}
    if names - {"index.html", "assets", MANIFEST} or not {"index.html", "assets"} <= names:
        raise ValueError("Unexpected bundle layout")
    asset_dir = root / "assets"
    if asset_dir.is_symlink() or not asset_dir.is_dir():
        raise ValueError("Invalid asset directory")
    paths = [root / "index.html", *sorted(asset_dir.iterdir())]
    if not 3 <= len(paths) <= 160:
        raise ValueError("Bundle file count outside budget")
    total = 0
    data = {}
    for path in paths:
        key = path.relative_to(root).as_posix()
        if (key != "index.html" and not ASSET.fullmatch(key)) or path.is_symlink() or not path.is_file():
            raise ValueError("Unexpected asset")
        size = path.stat().st_size
        total += size
        if size <= 0 or total > MAX_BYTES:
            raise ValueError("Bundle size outside budget")
        data[key] = path.read_bytes()
    return data


def describe(files):
    return {name: {"sha256": digest(content), "bytes": len(content)}
            for name, content in files.items()}


def seal(root):
    manifest = root / MANIFEST
    encoded = (json.dumps(describe(bundle_files(root)), sort_keys=True, indent=2) + "\n").encode()
    with manifest.open("xb") as handle:
        handle.write(encoded)
    return digest(encoded)


@lru_cache(maxsize=2)
def verified_bundle(root, expected):
    manifest = root / MANIFEST
    if (not SHA.fullmatch(expected) or manifest.is_symlink() or not manifest.is_file()
            or manifest.stat().st_size > 65536):
        raise ValueError("Invalid asset manifest")
    raw = manifest.read_bytes()
    if digest(raw) != expected:
        raise ValueError("Asset manifest digest differs")
    files = bundle_files(root)
    if json.loads(raw) != describe(files):
        raise ValueError("Workspace assets differ from the approved manifest")
    return files


def enabled():
    return os.getenv("REVIEW_REACT_WORKSPACE") == "1"


@router.api_route(PREFIX, methods=["GET", "HEAD"], include_in_schema=False)
def redirect():
    if not enabled():
        raise HTTPException(404)
    return RedirectResponse(PREFIX + "/")


@router.api_route(PREFIX + "/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
def workspace_asset(path: str, request: Request):
    raw_path = request.scope.get("raw_path", b"")
    if not enabled() or b"%" in raw_path or not (request.state.named or getattr(request.state, "public_frontend", False)):
        raise HTTPException(404)
    if ASSET.fullmatch(path):
        name = path
    elif path == "" or path in PAGES or NESTED.fullmatch(path):
        name = "index.html"
    else:
        raise HTTPException(404)
    return bundle_response(name)


def bundle_response(name: str):
    try:
        files = verified_bundle(Path(os.getenv("REVIEW_REACT_ASSETS", "/frontend")),
                                os.getenv("REVIEW_REACT_ASSET_SHA256", ""))
    except (OSError, ValueError):
        raise HTTPException(503, "Workspace bundle unavailable") from None
    if name not in files:
        raise HTTPException(404)
    return Response(files[name], media_type=TYPES[Path(name).suffix],
                    headers={"Content-Security-Policy": CSP})


if __name__ == "__main__":
    print(seal(Path(sys.argv[1])))
