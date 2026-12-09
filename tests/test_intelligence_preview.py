import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from benchmark.intelligence_preview import materialize,validate_candidate,run,EXPECTED_BLOBS,ADDITIONAL


class IntelligencePreviewTest(unittest.TestCase):
    def archive(self,rows):
        stream=io.BytesIO()
        with tarfile.open(fileobj=stream,mode="w") as tar:
            for name,data,kind in rows:
                info=tarfile.TarInfo(name)
                if kind=="link":
                    info.type=tarfile.SYMTYPE
                    info.linkname="/tmp/elsewhere"
                    tar.addfile(info)
                else:
                    info.size=len(data)
                    tar.addfile(info,io.BytesIO(data))
        return stream.getvalue()

    def test_archive_regular_files_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/"source"
            r=materialize(self.archive([("app/demo.py",b"pass\n","file")]),target)
            self.assertEqual(r,{"files":1,"bytes":5})
            self.assertEqual((target/"app/demo.py").read_bytes(),b"pass\n")

    def test_reject_traversal_symlink_and_case_collision(self):
        cases=[[("../escape",b"x","file")],[("app/link",b"","link")],
               [("app/A.py",b"x","file"),("app/a.py",b"y","file")]]
        for rows in cases:
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    materialize(self.archive(rows),Path(tmp)/"source")

    def test_exact_additive_candidate_and_blob_binding(self):
        engine="a"*40
        candidate="b"*40
        def git(root,*args):
            if args[0]=="rev-list":
                return (candidate+" "+engine+"\n").encode()
            if args[0]=="diff":
                return b"".join(b"A\0"+p.encode()+b"\0" for p in sorted(set(EXPECTED_BLOBS)|ADDITIONAL))
            path=args[-1]
            return ("100644 blob "+EXPECTED_BLOBS.get(path,"c"*40)+"\t"+path+"\0").encode()
        with patch("benchmark.intelligence_preview.git",side_effect=git):
            r=validate_candidate(candidate,engine)
        self.assertEqual(r["exact_tested_blobs"],25)
        self.assertEqual(r["additional_bridge_files"],3)

    def test_wrong_parent_and_no_consent(self):
        with patch("benchmark.intelligence_preview.git",return_value=b"b"*40+b" "+b"c"*40):
            with self.assertRaises(ValueError):
                validate_candidate("b"*40,"a"*40)
        with patch("benchmark.intelligence_preview.validate_candidate") as validate:
            with self.assertRaises(ValueError):
                run(None,"b"*40,"a"*40)
            validate.assert_not_called()


    def test_materialized_blobs_reject_transformation(self):
        from benchmark.intelligence_preview import verify_materialized
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            stage=Path(tmp)
            for path in set(EXPECTED_BLOBS)|ADDITIONAL:
                file=stage/path
                file.parent.mkdir(parents=True,exist_ok=True)
                file.write_bytes(b"pass\n")
            oid=hashlib.sha1(b"blob 5\0pass\n",usedforsecurity=False).hexdigest()
            def git(root,*args):
                return ("100644 blob "+oid+"\t"+args[-1]+"\0").encode()
            with patch("benchmark.intelligence_preview.git",side_effect=git):
                self.assertEqual(verify_materialized(stage,"b"*40),28)
                (stage/"app/advisory_identity.py").write_bytes(b"changed\n")
                with self.assertRaises(ValueError):
                    verify_materialized(stage,"b"*40)
