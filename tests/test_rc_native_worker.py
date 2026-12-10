import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from app.audit_execution import investigate,write_up,PUBLIC

class NativeWorkerTest(unittest.TestCase):
    def test_offline_never_dispatches(self):
        report={"repo":PUBLIC[0],"commit":PUBLIC[1],"snapshot_scope":"public_owasp_digest_cohort",
                "reviews":[],"tools":{}}
        with tempfile.TemporaryDirectory() as tmp, \
             patch("app.audit_execution.native_sast_tools.run") as native, \
             patch("app.audit_execution.course_sast.run") as reflection:
            result=investigate(report,None,Path(tmp),"offline",lambda:None,set())
            self.assertEqual(result["model_requests"],0)
            self.assertEqual(write_up(report,result)["automatic_decisions"],0)
            native.assert_not_called()
            reflection.assert_not_called()

    def test_private_hosted_request_does_not_dispatch(self):
        report={"repo":"private/repo","commit":"a"*40,"reviews":[],"tools":{}}
        with tempfile.TemporaryDirectory() as tmp, \
             patch("app.audit_execution.native_sast_tools.run") as native, \
             patch("app.audit_execution.course_sast.run") as reflection:
            result=investigate(report,None,Path(tmp),"hosted",lambda:None,set())
            self.assertEqual(result["reflection"]["status"],"private_egress_disabled")
            self.assertEqual(result["model_requests"],0)
            native.assert_not_called()
            reflection.assert_not_called()
