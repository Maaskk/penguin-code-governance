import json
import subprocess
import unittest
from unittest.mock import Mock
from app.vps_model_transport import read_vps,ssh_args

class VpsTransportTest(unittest.TestCase):
    def test_get_and_no_forwarding(self):
        run=Mock(return_value=subprocess.CompletedProcess([],0,b'{"models":[]}',b''))
        result=read_vps("root@host",2222,"penguin-r1-isolated-"+"a"*16,"GET","/api/tags",execute=run)
        self.assertEqual(result,{"models":[]})
        cmd=run.call_args.args[0]
        self.assertIn("StrictHostKeyChecking=yes",cmd)
        self.assertIn("ClearAllForwardings=yes",cmd)
        self.assertEqual(run.call_args.kwargs["input"],b"")
    def test_reject_wrong_target_and_worker(self):
        for target in ("-oProxyCommand=evil","root@host;bad"):
            with self.assertRaises(ValueError):
                ssh_args(target,2222)
        with self.assertRaises(ValueError):
            read_vps("root@host",2222,"penguin-model","GET","/api/tags")
    def test_reject_other_route_or_model(self):
        for method,path,body in (("POST","/api/pull",{}),("POST","/api/generate",{"model":"cloud"})):
            with self.assertRaises(ValueError):
                read_vps("root@host",2222,"penguin-r1-isolated-"+"a"*16,method,path,body)
    def test_no_retry(self):
        run=Mock(side_effect=subprocess.TimeoutExpired([],150))
        with self.assertRaises(subprocess.TimeoutExpired):
            read_vps("root@host",2222,"penguin-r1-isolated-"+"a"*16,"GET","/api/tags",execute=run)
        self.assertEqual(run.call_count,1)

    def test_second_pinned_model_transport(self):
        run=Mock(return_value=subprocess.CompletedProcess([],0,b'{"ok":true}',b''))
        r=read_vps("root@host",2222,"penguin-r1-isolated-"+"b"*16,"POST","/api/generate",
                   {"model":"qwen2.5:1.5b"},execute=run)
        self.assertTrue(r["ok"])
