import sys
import tempfile
import unittest
from pathlib import Path
from app.operational_scan import bounded_process

class Cancelled(Exception):
    pass

class ScannerCancellationTest(unittest.TestCase):
    def test_running_process_is_cancelled(self):
        with tempfile.TemporaryDirectory() as tmp:
            count=[0]
            def check():
                count[0]+=1
                if count[0]>1:
                    raise Cancelled()
            with self.assertRaises(Cancelled):
                bounded_process([sys.executable,"-c","import time; time.sleep(20)"],
                                Path(tmp)/"out",timeout=5,check=check)
            self.assertGreater(count[0],1)

    def test_successful_process_checks_deadline(self):
        with tempfile.TemporaryDirectory() as tmp:
            count=[]
            p=Path(tmp)/"out"
            self.assertEqual(bounded_process([sys.executable,"-c","print('ok')"],
                                            p,check=lambda:count.append(1)),0)
            self.assertEqual(p.read_bytes(),b"ok\n")
            self.assertTrue(count)
