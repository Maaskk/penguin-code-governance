import unittest
from unittest.mock import patch
from pathlib import Path

from benchmark.container_smoke import command,smoke,expected_payload

IMAGE="sha256:"+"a"*64


class ContainerSmokeTest(unittest.TestCase):
    def test_command_is_isolated_and_no_mounts_or_host_ports(self):
        c=command(["docker","--host","unix:///fixture.sock"],IMAGE,"fixture",{"server.py":"hash"})
        for key,value in (("--network","none"),("--pull=never",None),("--user","65534:65534"),
                          ("--read-only",None),("--cap-drop","ALL")):
            self.assertIn(key,c)
            if value:
                self.assertEqual(c[c.index(key)+1],value)
        for forbidden in ("-v","--mount","-p","--publish","--privileged"):
            self.assertNotIn(forbidden,c)
        self.assertIn(IMAGE,c)

    def test_no_consent_or_tag_rejected_before_read(self):
        with patch("benchmark.container_smoke.synthetic_database") as read:
            for image,consent in ((IMAGE,False),("reports:latest",True)):
                with self.assertRaises(ValueError):
                    smoke(image,Path("unused"),"b"*40,consent=consent)
            read.assert_not_called()

    def test_payload_requires_exact_commit(self):
        with self.assertRaises(ValueError):
            expected_payload("main")

    def test_invalid_source_never_contacts_docker(self):
        with patch("benchmark.container_smoke.synthetic_database",side_effect=ValueError("fixture")), \
             patch("benchmark.container_smoke.run_command") as docker:
            with self.assertRaises(ValueError):
                smoke(IMAGE,Path("unused"),"b"*40,consent=True)
            docker.assert_not_called()
