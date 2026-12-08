import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.gitleaks_scan import normalize,image_ref,run_scan
from app.review import read_scan

class GitleaksScanTest(unittest.TestCase):
    def setUp(self):
        self.manifest={"file.txt":{"sha256":"a"*64,"lines":3}}
        self.row={"File":"/src/file.txt","StartLine":2,"EndLine":2,
                  "RuleID":"untrusted-rule","Secret":"PRIVATE_VALUE",
                  "Match":"PRIVATE_VALUE","Fingerprint":"PRIVATE_VALUE",
                  "Description":"PRIVATE_VALUE","Author":"PRIVATE_VALUE"}
    def test_metadata_only_and_compatible_sarif(self):
        doc=normalize([self.row],self.manifest,42)
        self.assertNotIn("PRIVATE_VALUE",json.dumps(doc))
        self.assertNotIn("untrusted-rule",json.dumps(doc))
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"head-gitleaks.sarif"
            path.write_text(json.dumps(doc))
            rows,receipt=read_scan(path)
            self.assertEqual(receipt["issues"],[])
            self.assertEqual(len(rows),1)
            self.assertEqual(rows[0]["file"],"file.txt")
            self.assertEqual(rows[0]["line"],2)
    def test_empty_and_exit_status(self):
        self.assertEqual(normalize([],self.manifest,0)["runs"][0]["results"],[])
        for doc,code in (([],42),([self.row],0),([],1)):
            with self.assertRaises(ValueError):
                normalize(doc,self.manifest,code)
    def test_unscoped_path(self):
        for path in ("../secret.txt","/other/file.txt","/src/../file.txt"):
            with self.assertRaises(ValueError):
                normalize([dict(self.row,File=path)],self.manifest,42)
    def test_invalid_ranges(self):
        for start,end in ((True,2),(0,1),(2,4),(3,2)):
            with self.assertRaises(ValueError):
                normalize([dict(self.row,StartLine=start,EndLine=end)],self.manifest,42)
    def test_image_requires_digest(self):
        image="ghcr.io/gitleaks/gitleaks@sha256:"+"a"*64
        self.assertEqual(image_ref(image),image)
        for bad in ("gitleaks/gitleaks:latest","other/gitleaks@sha256:"+"a"*64):
            with self.assertRaises(ValueError):
                image_ref(bad)
    def test_missing_image_never_scans(self):
        image="ghcr.io/gitleaks/gitleaks@sha256:"+"a"*64
        with tempfile.TemporaryDirectory() as tmp,patch("app.gitleaks_scan.check_images",
                 return_value={"status":"blocked","reason":"missing_pinned_images"}), \
                 patch("app.gitleaks_scan.subprocess.run") as execute:
            path=Path(tmp)/"result"
            r=run_scan(Path(tmp),"a"*40,["file.txt"],image,path)
            self.assertEqual(r["scanner_runs"],0)
            self.assertFalse(path.exists())
            execute.assert_not_called()
