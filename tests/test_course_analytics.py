import asyncio
import os
import sys
import unittest
from app.course_analytics import sandbox as s
from benchmark.course_analytics import ROWS


class Analytics(unittest.TestCase):
    def test_totals(self):
        self.assertEqual(s.reference(ROWS), {"disagreements":2,"by_scanners":{"1":1,"2":2,"3":0,"4":0},
                                             "by_evidence":{"verified":1,"unknown":2}})

    def test_empty(self):
        self.assertEqual(s.reference([])["disagreements"],0)

    def test_bad_enum(self):
        with self.assertRaises(ValueError):
            s.validate([dict(ROWS[0],evidence="secret")])

    def test_bool_count(self):
        with self.assertRaises(ValueError):
            s.validate([dict(ROWS[0],scanner_count=True)])

    def test_extra_field(self):
        with self.assertRaises(ValueError):
            s.validate([dict(ROWS[0],path="private")])

    def test_duplicates(self):
        with self.assertRaises(ValueError):
            s.validate([ROWS[0]]*2)

    def test_row_limit(self):
        with self.assertRaises(ValueError):
            s.validate([ROWS[0]]*129)

    def test_wrong_result(self):
        with self.assertRaisesRegex(ValueError,"incorrect_result"):
            s.check_output(b'{"total":true}',{"total":1})

    def test_expression_boundaries(self):
        for expr in ("r.__class__", "open('file')", "x"*5000):
            with self.assertRaises(ValueError):
                s.validate_expression(expr)

    def test_command(self):
        cmd=s.command(["docker"],"course-test")
        for option in ("--network=none","--read-only","--user=65534:65534","--cap-drop=ALL",
                       "--security-opt=no-new-privileges","--pids-limit=16","--pull=never","--memory=64m"):
            self.assertIn(option,cmd)
        self.assertFalse(set(cmd)&{"-e","--env","-v","--mount","--privileged"})

    def test_timeout(self):
        with self.assertRaises(TimeoutError):
            asyncio.run(s.execute([sys.executable,"-c","import time;time.sleep(2)"],b"",0.1))

    def test_exit(self):
        with self.assertRaisesRegex(ValueError,"script_failed"):
            asyncio.run(s.execute([sys.executable,"-c","raise SystemExit(1)"],b""))

    def test_output_limit(self):
        with self.assertRaisesRegex(ValueError,"output_budget"):
            asyncio.run(s.execute([sys.executable,"-c","print('z'*4096)"],b""))

    @unittest.skipUnless(os.getenv("APPSEC_TEST_COURSE_GUEST") == "yes", "pinned analytics guest suite is opt-in")
    def test_network_and_mount_policy_live(self):
        docker = s.local_docker()
        import uuid
        # Docker Desktop can list dormant kernel tunnel devices in a networkless
        # namespace. Check interface flags and routes inside the guest.
        probe = """
import json, os, socket
from pathlib import Path
interfaces = [name for _, name in socket.if_nameindex()]
active = [name for name in interfaces
          if int((Path("/sys/class/net") / name / "flags").read_text(), 16) & 1]
routes = Path("/proc/net/route").read_text().splitlines()[1:]
ipv6 = Path("/proc/net/ipv6_route")
external_ipv6 = [line for line in ipv6.read_text().splitlines()
                 if line.split()[-1] != "lo"] if ipv6.exists() else []
print(json.dumps([active, routes, external_ipv6, os.getuid(), os.access("/", os.W_OK),
                  os.path.exists("/var/run/docker.sock")]))
"""
        cmd=s.command(docker,"course-test-"+uuid.uuid4().hex,probe)
        import json
        self.assertEqual(json.loads(asyncio.run(s.execute(cmd,b""))),[["lo"],[],[],65534,False,False])
