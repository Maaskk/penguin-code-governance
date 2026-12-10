import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from app.dojo_release_prepare import prepare,resolve,TAGS


def metadata(kind,tag):
    return {"name":tag,"images":[{"os":"linux","architecture":"amd64",
        "digest":"sha256:"+("a" if kind=="django" else "b")*64,"size":1234},
        {"os":"linux","architecture":"arm64","digest":"sha256:"+"c"*64,"size":123}]}


class ReleasePrepareTest(unittest.TestCase):
    def test_exact_platform_selection(self):
        result=resolve("django",metadata("django",TAGS["django"]))
        self.assertTrue(result["image"].endswith("sha256:"+"a"*64))
        doc=metadata("django",TAGS["django"])
        doc["images"].append(dict(doc["images"][0]))
        with self.assertRaises(ValueError):
            resolve("django",doc)
        doc=metadata("django","latest")
        with self.assertRaises(ValueError):
            resolve("django",doc)

    def test_no_consent_no_registry(self):
        read=Mock()
        with self.assertRaises(ValueError):
            prepare(Path("unused"),"penguin-dojo-pilot-test123",read=read)
        read.assert_not_called()

    def test_prepare_below_budget_without_start_or_credentials_in_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)/"pilot"
            r=prepare(directory,"penguin-dojo-pilot-test123",consent=True,read=metadata,
                      render_config=lambda d,p:(d/"compose.json").read_bytes(),
                      preflight=lambda d:{"architecture":"x86_64","status":"insufficient_planning_budget"})
            self.assertEqual(r["status"],"configuration_rendered_verified")
            self.assertFalse(r["installation_authorized"])
            self.assertEqual(r["container_mutations"],0)
            self.assertEqual(r["external_metadata_requests"],2)
            self.assertEqual((directory/"effective.json").stat().st_mode&0o777,0o600)
            doc=json.loads((directory/"compose.json").read_text())
            self.assertNotIn(doc["services"]["postgres"]["environment"]["POSTGRES_PASSWORD"],str(r))

    def test_effective_command_or_credentials_drift_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            def modified(d,p):
                doc=json.loads((d/"compose.json").read_text())
                doc["services"]["uwsgi"]["command"]=["unexpected"]
                return json.dumps(doc).encode()
            with self.assertRaises(ValueError):
                prepare(Path(tmp)/"pilot","penguin-dojo-pilot-test123",consent=True,
                        read=metadata,render_config=modified,preflight=lambda d:{"architecture":"x86_64"})
            self.assertFalse((Path(tmp)/"pilot/release-plan.json").exists())


    def test_distribution_manifest_digest_and_layer_budget(self):
        import hashlib
        from app.dojo_registry import metadata as registry
        media="application/vnd.oci.image.manifest.v1+json"
        body=json.dumps({"schemaVersion":2,"mediaType":media,"layers":[
            {"digest":"sha256:"+"c"*64,"size":1234}]}).encode()
        digest="sha256:"+hashlib.sha256(body).hexdigest()
        index=json.dumps({"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json",
            "manifests":[{"mediaType":media,"digest":digest,"size":len(body),
                          "platform":{"os":"linux","architecture":"amd64"}}]}).encode()
        read=Mock(side_effect=[json.dumps({"token":"a"*40}).encode(),index,body])
        result=resolve("django",registry("django",TAGS["django"],read=read))
        self.assertTrue(result["image"].endswith(digest))
        self.assertEqual(result["compressed_bytes"],1234)
        self.assertEqual(read.call_count,3)
        self.assertTrue(read.call_args.args[0].endswith(digest))
        read=Mock(side_effect=[json.dumps({"token":"a"*40}).encode(),index,body+b" "])
        with self.assertRaises(ValueError):
            registry("django",TAGS["django"],read=read)

    def test_curl_no_tls_bypass_or_token_in_arguments(self):
        from app.dojo_registry import curl,RegistryTransportError
        from types import SimpleNamespace
        token="SECRET"+"a"*40
        runner=Mock(return_value=SimpleNamespace(returncode=0,stdout=b"{}\n200"))
        self.assertEqual(curl("https://registry-1.docker.io/v2/example","manifest",
                              token=token,runner=runner),b"{}")
        cmd=runner.call_args.args[0]
        self.assertEqual(cmd[:2],["curl","--disable"])
        self.assertNotIn("--insecure",cmd)
        self.assertNotIn("--location",cmd)
        self.assertNotIn(token," ".join(cmd))
        self.assertIn(token.encode(),runner.call_args.kwargs["input"])
        runner.return_value=SimpleNamespace(returncode=60,stdout=b"")
        with self.assertRaises(RegistryTransportError) as caught:
            curl("https://auth.docker.io/token","anonymous_token",runner=runner)
        self.assertEqual(caught.exception.category,"certificate_verification")


    def test_preparation_failure_phase_is_safe(self):
        from app.dojo_release_prepare import PreparationError
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)/"pilot"
            with self.assertRaises(PreparationError) as caught:
                prepare(folder,"penguin-dojo-pilot-test123",consent=True,read=metadata,
                        render_config=Mock(side_effect=OSError("PRIVATE VALUE")),
                        preflight=lambda d:{"architecture":"x86_64"})
            self.assertEqual(caught.exception.phase,"compose_render")
            self.assertEqual(caught.exception.reason,"OSError")
            self.assertNotIn("PRIVATE VALUE",str(caught.exception))
            self.assertFalse((folder/"release-plan.json").exists())
