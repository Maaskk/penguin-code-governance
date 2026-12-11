"""Local acceptance harness. Results contain public test metadata only."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/"tests")]
suite=unittest.defaultTestLoader.discover(str(ROOT/"tests"),pattern="test_r7_course_worker.py")
started=time.monotonic()
result=unittest.TextTestRunner(verbosity=2).run(suite)
summary={"tests":result.testsRun,"failures":len(result.failures),"errors":len(result.errors),
         "skipped":len(result.skipped),"seconds":time.monotonic()-started}
print(json.dumps(summary))
raise SystemExit(not result.wasSuccessful())
