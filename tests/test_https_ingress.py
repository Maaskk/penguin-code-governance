"""Authority and Origin checks plus scoped Basic-auth SQLite integration."""
import os
import unittest
from unittest.mock import patch
import test_workspace_api as fixture
from ingress import Ingress, public_host, loopback
from server import app


class Configuration(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(public_host("audit.example.test"),"audit.example.test")
        self.assertIsNone(public_host(None))

    def test_reject_invalid(self):
        for name in ("","*.test","Example.test","https://example.test","example.test:443","example.test/",
                     "user@example.test","a,b.test","a..test","a.test.","a_.test","é.test","127.0.0.1"):
            with self.subTest(name=name),self.assertRaises(ValueError):
                public_host(name)

    def test_local_authority(self):
        for host in ("localhost","localhost:18821","127.0.0.1:80","[::1]:8080"):
            self.assertTrue(loopback(host))
        for host in ("localhost.evil","localhost:0","localhost:99999","::1","127.1"):
            self.assertFalse(loopback(host))


class HTTPS(unittest.TestCase):
    def setUp(self):
        fixture.WorkspaceAPI.setUp(self)
        layer=next(m for m in app.user_middleware if m.cls is Ingress)
        previous=layer.kwargs["hostname"]
        layer.kwargs["hostname"]="audit.example.test"
        app.middleware_stack=None
        def restore():
            layer.kwargs["hostname"]=previous
            app.middleware_stack=None
        self.addCleanup(restore)

    def request(self,method,path,*,user="writer",headers=None,**kwargs):
        h={"host":"audit.example.test",**(headers or {})}
        return self.api.request(method,path,headers=h,auth=(user,self.password) if user else None,**kwargs)

    def test_auth_and_cache(self):
        r=self.request("GET","/api/runs",user=None)
        self.assertEqual(r.status_code,401)
        self.assertIn("no-store",r.headers["cache-control"])
        r=self.request("GET",self.base,user="other")
        self.assertEqual(r.status_code,404)
        self.assertIn("no-store",r.headers["cache-control"])

    def test_host_before_auth(self):
        for host in ("evil.test","audit.example.test:443","audit.example.test.evil","audit.example.test,localhost"):
            r=self.request("GET","/api/runs",user=None,headers={"host":host})
            self.assertEqual(r.status_code,400)
            self.assertNotIn("www-authenticate",r.headers)
            self.assertIn("no-store",r.headers["cache-control"])

    def test_duplicate_host(self):
        r=self.api.get("/api/runs",headers=[("host","audit.example.test"),("host","localhost")])
        self.assertEqual(r.status_code,400)

    def test_exact_https_review(self):
        r=self.request("POST",self.decision,headers={"origin":"https://audit.example.test"},json=self.payload)
        self.assertEqual(r.status_code,200)
        self.assertEqual(self.request("POST",self.decision,headers={"origin":"https://audit.example.test"},
                                      json=self.payload).status_code,409)

    def test_bad_origin(self):
        for origin in ("http://audit.example.test","https://audit.example.test.evil","null",
                       "https://audit.example.test:443","https://audit.example.test/","https://audit.example.test https://evil.test"):
            r=self.request("POST",self.decision,headers={"origin":origin},json=self.payload)
            self.assertEqual(r.status_code,403)

    def test_duplicate_origin(self):
        r=self.api.post(self.decision,auth=("writer",self.password),json=self.payload,
                        headers=[("host","audit.example.test"),("origin","https://audit.example.test"),
                                 ("origin","https://audit.example.test")])
        self.assertEqual(r.status_code,403)

    def test_viewer_and_cross_site(self):
        r=self.request("POST",self.decision,user="reader",headers={"origin":"https://audit.example.test"},json=self.payload)
        self.assertEqual(r.status_code,403)
        r=self.request("POST",self.decision,headers={"sec-fetch-site":"cross-site"},json=self.payload)
        self.assertEqual(r.status_code,403)

    def test_nonbrowser_and_forwarded_spoof(self):
        self.assertEqual(self.request("POST",self.decision,json=self.payload).status_code,200)
        r=self.request("GET","/api/runs",headers={"host":"evil.test","x-forwarded-host":"audit.example.test",
                       "x-forwarded-proto":"https","cf-access-authenticated-user-email":"test@example.test"})
        self.assertEqual(r.status_code,400)

    def test_browser_session_through_http_origin(self):
        with patch.dict(os.environ, {"APPSEC_SESSION_AUTH": "1"}):
            auth = {"user": "writer", "password": self.password}
            for origin in ("http://audit.example.test", "https://audit.example.test:443", None):
                headers = {"origin": origin} if origin is not None else {}
                response = self.request("POST", "/api/operations/auth.login", user=None, headers=headers, json=auth)
                self.assertEqual(response.status_code, 403)
            response = self.request("POST", "/api/operations/auth.login", user=None,
                                    headers={"origin": "https://audit.example.test"}, json=auth)
            self.assertEqual(response.status_code, 200)
            self.assertIn("HttpOnly", response.headers["set-cookie"])
            self.assertIn("Secure", response.headers["set-cookie"])
            cookie = response.headers["set-cookie"].split(";", 1)[0]
            authenticated = self.request("GET", "/api/workspace/context/me", user=None, headers={"cookie": cookie})
            self.assertEqual(authenticated.status_code, 200)
            self.assertEqual(authenticated.json()["user"], "writer")
            for origin in ("https://malicious.test", "http://audit.example.test"):
                denied = self.request("POST", "/api/operations/logout", user=None,
                                      headers={"cookie": cookie, "origin": origin})
                self.assertEqual(denied.status_code, 403)
            logout = self.request("POST", "/api/operations/logout", user=None,
                                  headers={"cookie": cookie, "origin": "https://audit.example.test"})
            self.assertEqual(logout.status_code, 200)
            self.assertEqual(self.request("GET", "/api/workspace/context/me", user=None,
                                          headers={"cookie": cookie}).status_code, 401)

    def test_fallback_requires_its_own_origin(self):
        layer = next(m for m in app.user_middleware if m.cls is Ingress)
        with patch.dict(layer.kwargs, fallback="backup.example.test"), patch.dict(
            os.environ, APPSEC_SESSION_AUTH="1"
        ):
            app.middleware_stack = None
            for host, other in [("backup.example.test", "audit.example.test"),
                                ("audit.example.test", "backup.example.test")]:
                for origin, status in [(other, 403), (host, 200)]:
                    response = self.request("POST", "/api/operations/auth.login", user=None,
                        headers={"host": host, "origin": "https://" + origin},
                        json={"user": "writer", "password": self.password})
                    self.assertEqual(response.status_code, status)
                    if status == 200:
                        self.assertNotIn("domain=", response.headers["set-cookie"].lower())

    def test_without_public_configuration(self):
        layer=next(m for m in app.user_middleware if m.cls is Ingress)
        layer.kwargs["hostname"]=None
        app.middleware_stack=None
        self.assertEqual(self.request("GET","/api/runs").status_code,400)
        self.assertEqual(self.api.get("/api/runs",headers={"host":"localhost"},auth=("writer",self.password)).status_code,200)
