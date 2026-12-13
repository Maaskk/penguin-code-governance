"""The premium bundle uses the same authenticated HTTP entry point as the API."""
import hashlib
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "deploy"), str(ROOT / "app")]
import store
from accounts import provision
from frontend_bundle import seal, verified_bundle
from server import app


class FrontendBundleTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name)
        self.assets = path / "bundle"
        (self.assets / "assets").mkdir(parents=True)
        (self.assets / "index.html").write_text('<script src="/workspace/app/assets/app-X.js"></script>')
        (self.assets / "assets/app-X.js").write_text("export const value = 1;")
        (self.assets / "assets/app-X.css").write_text("body { color: black; }")
        self.sha = seal(self.assets)
        self.auth = ("bundle-viewer", "disposable-fixture-password")
        self.addCleanup(verified_bundle.cache_clear)
        db = patch.object(store, "DB", path / "state.sqlite")
        db.start()
        self.addCleanup(db.stop)
        env = patch.dict(os.environ, PENGUIN_AUTH="accounts", REVIEW_REACT_WORKSPACE="1",
                         REVIEW_REACT_ASSETS=str(self.assets), REVIEW_REACT_ASSET_SHA256=self.sha)
        env.start()
        self.addCleanup(env.stop)
        provision(self.auth[0], "viewer", self.auth[1], [])
        self.client = TestClient(app, base_url="http://localhost")
        self.addCleanup(self.client.close)

    def get(self, path):
        return self.client.get(path, auth=self.auth)

    def test_scoped_auth_and_cache_headers(self):
        for path in ("/workspace/app/", "/workspace/app/assets/app-X.js"):
            deny = self.client.get(path)
            self.assertEqual(deny.status_code, 401)
            self.assertEqual(deny.headers["cache-control"], "private, no-store")
            ok = self.get(path)
            self.assertEqual(ok.status_code, 200)
            self.assertEqual(ok.headers["cache-control"], "private, no-store")
            self.assertEqual(ok.headers["x-content-type-options"], "nosniff")
            self.assertIn("frame-ancestors 'none'", ok.headers["content-security-policy"])
        self.assertEqual(self.get("/api/runs").json(), [])
        self.assertEqual(self.get("/api/workspace/context/me").json(),
                         {"user": self.auth[0], "can_review": False})

    def test_deep_routes_and_assets_are_distinct(self):
        for path in ("", "runs/abc/cases/def", "runs/abc/jobs/def", "repositories/n/a"):
            self.assertIn("<script", self.get("/workspace/app/" + path).text)
        for path in ("assets/missing.js", "assets/%2e%2e/app-X.js", "assets/app-X.css.map",
                     "something.json", "api/runs", "assets/asset-manifest.json"):
            self.assertEqual(self.get("/workspace/app/" + path).status_code, 404)
        css = self.get("/workspace/app/assets/app-X.css")
        self.assertTrue(css.headers["content-type"].startswith("text/css"))
        self.assertEqual(self.get("/workspace").status_code, 200)
        self.assertEqual(self.get("/api/unknown").status_code, 404)

    def test_bundle_disabled_or_unapproved(self):
        with patch.dict(os.environ, REVIEW_REACT_WORKSPACE="0"):
            self.assertEqual(self.get("/workspace/app/").status_code, 404)
            self.assertEqual(self.get("/workspace").status_code, 200)
        with patch.dict(os.environ, REVIEW_REACT_ASSET_SHA256="0" * 64):
            self.assertEqual(self.get("/workspace/app/").status_code, 503)
        script = self.assets / "assets/app-X.js"
        script.unlink()
        script.symlink_to(self.assets / "index.html")
        self.assertEqual(self.get("/workspace/app/assets/app-X.js").status_code, 503)

    def test_public_landing_and_invite_preserve_workspace_auth(self):
        self.assertEqual(self.client.get("/").status_code, 401)
        with patch.dict(os.environ, APPSEC_SESSION_AUTH="1"):
            home = self.client.get("/")
            self.assertEqual(home.status_code, 200)
            self.assertEqual(home.text, (self.assets / "index.html").read_text())
            self.assertIn("frame-ancestors 'none'", home.headers["content-security-policy"])
            self.assertEqual(self.client.head("/").status_code, 200)
            self.assertEqual(self.client.get("/?run=private").status_code, 401)
            self.assertEqual(self.client.get("/api/runs").status_code, 401)
            self.assertEqual(self.client.get("/workspace/app/accept-invite").status_code, 200)
            overview = self.client.get("/workspace/app/overview", follow_redirects=False)
            self.assertEqual(overview.status_code, 307)
            self.assertEqual(overview.headers["location"], "/workspace/app/login?return_to=%2Foverview")
            self.assertEqual(self.get("/workspace/app/overview").status_code, 200)

    def test_research_bound_to_public_archived_counts(self):
        receipt = self.get("/api/workspace/research/cohorts").json()
        evidence = ROOT / receipt["evidence_path"]
        self.assertEqual(receipt["evidence_sha256"], hashlib.sha256(evidence.read_bytes()).hexdigest())
        self.assertIsNone(receipt["holdout"])
        for row in receipt["methods"]:
            self.assertEqual(sum(row[k] for k in ("tp", "fp", "fn", "tn")), receipt["files"])
