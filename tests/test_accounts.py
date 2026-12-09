import base64
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
from accounts import authorize, provision, authenticate, derive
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


    def test_scope_snapshot_rejects_corrupt_scope_and_empty_is_not_global(self):
        password="sample-test-only-pass"
        header="Basic "+base64.b64encode(("test:"+password).encode()).decode()
        with tempfile.TemporaryDirectory() as tmp, patch.object(store,"DB",Path(tmp)/"test.db"),patch.dict(os.environ,PENGUIN_AUTH="accounts"):
            provision("test","viewer",password,[])
            self.assertEqual(authenticate(header,"GET"),(200,"test","viewer",[]))
            for bad in ("null","{}","[1]","not json",'["team/../repo"]'):
                with store.database() as db:
                    db.execute("UPDATE scopes SET repos=? WHERE name='test'",(bad,))
                self.assertEqual(authenticate(header,"GET")[0],403)

    def test_revocation_and_rotation_during_derivation_fail_closed(self):
        password="sample-test-only-pass"
        header="Basic "+base64.b64encode(("test:"+password).encode()).decode()
        with tempfile.TemporaryDirectory() as tmp,patch.object(store,"DB",Path(tmp)/"test.db"),patch.dict(os.environ,PENGUIN_AUTH="accounts"):
            for sql in ("DELETE FROM users WHERE name='test'",
                        "UPDATE users SET role='viewer' WHERE name='test'",
                        "UPDATE scopes SET repos='[]' WHERE name='test'"):
                provision("test","reviewer",password,["team/repo"])
                def changed(p,s):
                    with store.database() as db:
                        db.execute(sql)
                    return derive(p,s)
                with patch("accounts.derive",side_effect=changed):
                    self.assertEqual(authenticate(header,"POST")[0],401)

    def test_invalid_provision_scope_rejected(self):
        for value in ("team/repo",["team/repo","team/repo"],[None],["../repo"],{"repo":"team/repo"}):
            with self.assertRaises(ValueError):
                provision("test","viewer","sample-test-only-pass",value)
