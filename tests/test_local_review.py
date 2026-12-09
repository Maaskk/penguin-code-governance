import unittest
from unittest.mock import patch
from benchmark.local_review import permitted,guarded


class LocalReviewTest(unittest.TestCase):
    def test_only_human_mutations(self):
        key="a"*24
        for path in (f"/api/workspace/{key}/reports",f"/api/workspace/{key}/case/notes",
                     f"/api/workspace/{key}/case/assignment",f"/api/workspace/{key}/case/status",
                     f"/api/workspace/{key}/case/evidence-response",
                     f"/api/runs/{key}/findings/case/decision"):
            self.assertTrue(permitted("POST",path))
        for path in (f"/api/runs/{key}/findings/case/assist",f"/api/workspace/{key}/executions",
                     f"/api/workspace/{key}/product-reviews","/api/publish"):
            self.assertFalse(permitted("POST",path))
        self.assertFalse(permitted("DELETE","/api/runs"))
        self.assertTrue(permitted("GET","/workspace"))

    def test_guard_blocks_model_before_application(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        app=FastAPI()
        @app.post("/api/runs/{key}/findings/{fid}/assist")
        def model(key:str,fid:str):
            raise AssertionError("Must never execute")
        @app.get("/workspace")
        def read():
            return {"ok":True}
        with TestClient(guarded(app)) as c:
            self.assertEqual(c.post("/api/runs/"+"a"*24+"/findings/case/assist").status_code,403)
            self.assertEqual(c.get("/workspace").json(),{"ok":True})


    def test_input_diagnostic_only_contains_fixed_message(self):
        from benchmark.local_review import input_check,OperatorInputError
        with self.assertRaisesRegex(OperatorInputError,"Password confirmation differs"):
            input_check(False,"Password confirmation differs")
        input_check(True,"unused")


    def test_source_route_requires_explicit_bound_ordinary_run(self):
        ordinary="a"*24
        restricted="b"*24
        path=f"/api/workspace/{ordinary}/case/source/0"
        self.assertFalse(permitted("GET",path))
        self.assertTrue(permitted("GET",path,ordinary))
        self.assertFalse(permitted("GET",path,restricted))
        self.assertFalse(permitted("POST",path,ordinary))
        self.assertFalse(permitted("GET",f"/api/workspace/{ordinary}/case/source/../0",ordinary))
