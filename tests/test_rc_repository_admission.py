import json
from pathlib import Path
import tempfile
import unittest
from app.audit_repository import enrollment, scan_pair

class RepositoryAdmissionTest(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.registry=self.root/"registry.json"
        self.item={"repo":"team/repo","checkout":str(self.root),"base":"a"*40,
                   "head":"b"*40,"paths":["src/A.java","script.py"],"bandit_image":None}
        self.report={"repo":"team/repo","commit":"b"*40}

    def write(self,entries):
        self.registry.write_text(json.dumps(entries))
        self.registry.chmod(0o600)

    def test_exact_enrollment(self):
        self.write([self.item])
        self.assertEqual(enrollment(self.registry,self.report),self.item)
        with self.assertRaises(ValueError):
            enrollment(self.registry,dict(self.report,commit="c"*40))

    def test_duplicate_and_malformed_registry(self):
        for entries in ([self.item,self.item],[self.item,42],[dict(self.item,paths=[{}])],
                        [dict(self.item,paths=["../x.py"])],[dict(self.item,paths=["A.py","a.py"])],
                        [dict(self.item,bandit_image="latest")]):
            self.write(entries)
            with self.assertRaises(ValueError):
                enrollment(self.registry,self.report)

    def test_private_registry_and_symlink(self):
        self.write([self.item])
        self.registry.chmod(0o644)
        with self.assertRaises(ValueError):
            enrollment(self.registry,self.report)
        self.registry.chmod(0o600)
        link=self.root/"link"
        link.symlink_to(self.registry)
        with self.assertRaises(OSError):
            enrollment(link,self.report)

    def test_secret_scope_rejected_before_scanning(self):
        with self.assertRaises(ValueError):
            scan_pair(self.item,self.root,lambda:None,{"script.py"})

    def test_full_scan_requires_explicit_authorization(self):
        for full in ({"authorized":False,"secret_paths":["secret.txt"],"trivy_cache":str(self.root)},
                     {"authorized":True,"secret_paths":["script.py"],"trivy_cache":str(self.root)}):
            self.write([dict(self.item,bandit_image="sha256:"+"a"*64,full_scan=full)])
            with self.assertRaises(ValueError):
                enrollment(self.registry,self.report)
        valid=dict(self.item,bandit_image="sha256:"+"a"*64,full_scan={
            "authorized":True,"secret_paths":["secret.txt"],"trivy_cache":str(self.root)})
        self.write([valid])
        self.assertEqual(enrollment(self.registry,self.report),valid)
