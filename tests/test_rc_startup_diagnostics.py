import unittest
from benchmark.rc_deployment_smoke import readiness_summary

class ReadinessDiagnostics(unittest.TestCase):
    def diagnose(self,state=None,status=None,transport=None,logs="",inside=None):
        return readiness_summary(state or {},status,transport,logs,inside or {})
    def test_exit(self):
        r=self.diagnose({"Running":False,"ExitCode":1},logs="ModuleNotFoundError: secret-example")
        self.assertEqual(r["cause"],"container_exited")
        self.assertIn("missing_module",r["log_categories"])
        self.assertNotIn("secret-example",str(r))
    def test_oom(self):
        self.assertEqual(self.diagnose({"Running":False,"OOMKilled":True})["cause"],"container_oom")
    def test_auth(self):
        self.assertEqual(self.diagnose({"Running":True},401)["cause"],"authenticated_request_rejected")
    def test_database(self):
        r=self.diagnose({"Running":True},500,logs="sqlite3.OperationalError: unable to open database file")
        self.assertEqual(r["cause"],"application_http_500")
        self.assertIn("sqlite_open_failure",r["log_categories"])
    def test_network(self):
        r=self.diagnose({"Running":True},transport="ConnectError",inside={"http_status":401})
        self.assertEqual(r["cause"],"host_loopback_unreachable")
    def test_permissions(self):
        self.assertEqual(self.diagnose({"Running":True},inside={"db_writable":False})["cause"],"state_permissions")
    def test_unknown(self):
        self.assertEqual(self.diagnose()["cause"],"readiness_unresolved")
