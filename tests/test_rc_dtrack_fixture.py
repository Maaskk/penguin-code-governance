import json
from pathlib import Path
import tempfile
import unittest
from app.dtrack_fixture import run,PROJECT_NAME,COMPONENT,VERSION

PROJECT="12345678-1234-1234-1234-123456789abc"
REV="a"*40
class Fake:
    def __init__(self,fail=False,name=PROJECT_NAME):
        self.puts=0
        self.fail=fail
        self.name=name
    def request(self,method,path,payload=None):
        if path=="/api/version":
            return {"version":VERSION}
        if path=="/api/v1/project/"+PROJECT:
            return {"uuid":PROJECT,"name":self.name,"version":REV,"lastBomImport":1 if self.puts else None}
        if path.startswith("/api/v1/component/project/"):
            return [dict(COMPONENT)] if self.puts else []
        if method=="PUT":
            self.puts+=1
            if self.fail:
                raise OSError("uncertain transport")
            return {"token":PROJECT}
        if path.startswith("/api/v1/bom/token/"):
            return {"processing":False}
        if path.startswith("/api/v1/metrics/project/"):
            return {"components":1,"vulnerabilities":0}
        raise AssertionError(path)

class DtrackFixtureTest(unittest.TestCase):
    def test_dry_run_has_no_upload(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake=Fake()
            result=run(fake,PROJECT,REV,Path(tmp)/"dry")
            self.assertEqual(result["status"],"scope_verified_no_upload")
            self.assertEqual(fake.puts,0)

    def test_readback_and_reservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake=Fake()
            result=run(fake,PROJECT,REV,Path(tmp)/"one",True)
            self.assertEqual(result["status"],"verified_synthetic_bom_readback")
            self.assertEqual(fake.puts,1)
            with self.assertRaises(FileExistsError):
                run(Fake(),PROJECT,REV,Path(tmp)/"another",True)

    def test_uncertain_not_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake=Fake(fail=True)
            result=run(fake,PROJECT,REV,Path(tmp)/"one",True)
            self.assertEqual(result["status"],"manual_reconciliation_required")
            self.assertEqual(fake.puts,1)
            with self.assertRaises(FileExistsError):
                run(Fake(),PROJECT,REV,Path(tmp)/"another",True)

    def test_wrong_project_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake=Fake(name="wrong")
            with self.assertRaises(ValueError):
                run(fake,PROJECT,REV,Path(tmp)/"wrong",True)
            self.assertEqual(fake.puts,0)
