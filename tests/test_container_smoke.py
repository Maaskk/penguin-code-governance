import unittest
from unittest.mock import patch
from pathlib import Path

from benchmark.container_smoke import command,smoke,expected_payload,probe_result,STEPS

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


    def test_probe_failure_diagnostic_is_bounded_and_redacted(self):
        raw=b"PENGUIN_SMOKE_STAGE:import_runtime\nPENGUIN_SMOKE_STAGE:payload\n"
        r=probe_result(raw,b"AssertionError: PRIVATE fixture",1)
        self.assertEqual(r["probe_stage"],"payload")
        self.assertEqual(r["diagnostic"],"AssertionError")
        self.assertNotIn("PRIVATE",str(r))
        self.assertEqual(probe_result(b"",b"failed to create",125)["probe_stage"],"docker_launch")

    def test_probe_stage_sequence_required_for_success(self):
        import json
        raw=("\n".join("PENGUIN_SMOKE_STAGE:"+s for s in STEPS)+"\n"+
             json.dumps({"status":"verified"})).encode()
        self.assertEqual(probe_result(raw,b"",0)["status"],"verified")
        for invalid in (b'{"status":"verified"}',b"PENGUIN_SMOKE_STAGE:completed\n"):
            with self.assertRaises(ValueError):
                probe_result(invalid,b"",0)


    def test_optional_semantic_probe_requires_extra_stage(self):
        import json
        steps=STEPS[:-1]+("semantic_receipts","completed")
        raw=("\n".join("PENGUIN_SMOKE_STAGE:"+s for s in steps)+"\n"+
             json.dumps({"status":"verified","semantic_receipt_http":True})).encode()
        self.assertTrue(probe_result(raw,b"",0,semantic=True)["semantic_receipt_http"])
        with self.assertRaises(ValueError):
            probe_result(raw,b"",0)
        old=("\n".join("PENGUIN_SMOKE_STAGE:"+s for s in STEPS)+"\n"+
             json.dumps({"status":"verified"})).encode()
        with self.assertRaises(ValueError):
            probe_result(old,b"",0,semantic=True)
        failed=("\n".join("PENGUIN_SMOKE_STAGE:"+s for s in steps[:-1])+"\n").encode()
        self.assertEqual(probe_result(failed,b"AssertionError: PRIVATE",1,semantic=True)["probe_stage"],
                         "semantic_receipts")

    def test_optional_fixture_does_not_add_mounts_or_network(self):
        import json
        doc={"report":{"title":"Synthetic fixture"},"envelope":{}}
        c=command(["docker"],IMAGE,"fixture",{"server.py":"hash"},fixture=doc)
        self.assertEqual(json.loads(c[-1]),doc)
        self.assertEqual(c[c.index("--network")+1],"none")
        self.assertNotIn("--mount",c)
        with self.assertRaises(ValueError):
            command(["docker"],IMAGE,"fixture",{},fixture={"over":"x"*65536})


    def test_r3_mode_has_isolated_stdin_and_required_stage(self):
        import json
        c=command(["docker"],IMAGE,"fixture",{},r3=True)
        self.assertEqual(c[-1],"r3-stdin")
        self.assertEqual(c[c.index("--network")+1],"none")
        self.assertNotIn("--mount",c)
        steps=STEPS[:-1]+("r3_receipts","completed")
        raw=("\n".join("PENGUIN_SMOKE_STAGE:"+s for s in steps)+"\n"+
             json.dumps({"status":"verified"})).encode()
        self.assertEqual(probe_result(raw,b"",0,r3=True)["status"],"verified")
        with self.assertRaises(ValueError):
            probe_result(raw,b"",0,semantic=True)
        with self.assertRaises(ValueError):
            command(["docker"],IMAGE,"fixture",{},fixture={},r3=True)

    def test_r3_fixture_rejects_private_report_before_docker(self):
        from benchmark.container_smoke import r3_input
        with self.assertRaises(ValueError):
            r3_input({"report":{"repo":"private/repo"},"envelopes":[]},b"db")
