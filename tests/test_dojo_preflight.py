import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
import subprocess

from app.dojo_preflight import GIB,evaluate,inspect,local_socket


class PreflightTest(unittest.TestCase):
    def test_planning_budget_and_no_production_claim(self):
        r=evaluate(4,8*GIB,30*GIB,"aarch64","2.39.1")
        self.assertEqual(r["status"],"planning_budget_met")
        self.assertEqual(r["docker_storage_free"],"not_measured")
        self.assertFalse(r["production_approved"])
        self.assertFalse(r["upstream_parser_verified"])
        self.assertIn("arm64_upstream_integration_testing_limited",r["limitations"])

    def test_insufficient_independent_budgets(self):
        for cpu,memory,disk in ((1,8*GIB,30*GIB),(4,7*GIB,30*GIB),(4,8*GIB,19*GIB)):
            self.assertEqual(evaluate(cpu,memory,disk,"amd64","v2.39.1")["status"],
                             "insufficient_planning_budget")

    def test_remote_or_missing_endpoint_rejected(self):
        for endpoint in ("tcp://example.org:2375","ssh://admin@example.org",
                         "unix:///no/such/docker.sock","unix:///tmp/../docker.sock"):
            with self.assertRaises(ValueError):
                local_socket(endpoint)

    def test_inspection_never_connects_remote_daemon(self):
        with tempfile.TemporaryDirectory() as tmp:
            run=Mock(side_effect=["remote","ssh://admin@example.org"])
            r=inspect(tmp,run=run)
        self.assertEqual(r["status"],"incomplete")
        self.assertEqual(run.call_count,2)
        self.assertEqual(r["container_mutations"],0)

    def test_local_inventory_uses_only_read_commands(self):
        run=Mock(side_effect=["desktop-linux","unix:///fixture/docker.sock",
                              f"6 {10*GIB} aarch64","2.39.1"])
        with tempfile.TemporaryDirectory() as tmp:
            r=inspect(tmp,run=run,endpoint_check=lambda x:x,
                      disk=lambda p:SimpleNamespace(free=40*GIB))
        self.assertEqual(r["status"],"planning_budget_met")
        self.assertEqual(run.call_args_list[2].args[0],
                         ["docker","--host","unix:///fixture/docker.sock","info","--format",
                          "{{.NCPU}} {{.MemTotal}} {{.Architecture}}"])
        self.assertEqual(run.call_args_list[3].args[0][-3:],["compose","version","--short"])

    def test_timeout_redacted(self):
        run=Mock(side_effect=subprocess.TimeoutExpired(["PRIVATE"],15))
        with tempfile.TemporaryDirectory() as tmp:
            r=inspect(tmp,run=run)
        self.assertEqual(r["status"],"incomplete")
        self.assertNotIn("PRIVATE",str(r))
