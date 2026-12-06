import base64
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
from accounts import authorize, provision
import store


class AccessTest(unittest.TestCase):
    def test_named_roles_and_rotation(self):
        password = "sample-test-only-pass"
        header = "Basic " + base64.b64encode(("test:" + password).encode()).decode()
        with tempfile.TemporaryDirectory() as tmp, patch.object(store, "DB", Path(tmp)/"test.db"), patch.dict(os.environ, PENGUIN_AUTH="accounts"):
            self.assertEqual(authorize("", "GET")[0], 401)
            provision("test", "viewer", password)
            self.assertEqual(authorize(header, "GET"), (200, "test"))
            self.assertEqual(authorize(header, "POST")[0], 403)
            provision("test", "reviewer", password)
            self.assertEqual(authorize(header, "POST"), (200, "test"))
            provision("test", "reviewer", password + "2")
            self.assertEqual(authorize(header, "GET")[0], 401)
