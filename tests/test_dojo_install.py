import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

from app.dojo_config_guard import SERVICES
from app.dojo_install import bound_plan,assert_fresh,parse_ps,install,pinned_images
from app.dojo_release_prepare import prepare,TAGS

PROJECT="penguin-dojo-pilot-test123"


def metadata(kind,tag):
    return {"name":tag,"images":[{"os":"linux","architecture":"amd64",
        "digest":"sha256:"+("a" if kind=="django" else "b")*64,"size":1234}]}


class InstallTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory=Path(tmp.name)/"pilot"
        prepare(self.directory,PROJECT,consent=True,read=metadata,
                render_config=lambda d,p:(d/"compose.json").read_bytes(),
                preflight=lambda d:{"architecture":"amd64","status":"planning_budget_met"})

    def test_exact_prepared_plan_and_digest_tampering(self):
        _,plan,checksum,source,effective,shape=bound_plan(self.directory,PROJECT)
        self.assertEqual(source,effective)
        self.assertEqual(shape["services"],7)
        self.assertEqual(len(checksum),64)
        path=self.directory/"compose.json"
        doc=json.loads(path.read_text())
        doc["services"]["uwsgi"]["entrypoint"]=["unexpected"]
        path.write_text(json.dumps(doc))
        with self.assertRaises(ValueError):
            bound_plan(self.directory,PROJECT)

    def test_no_install_without_both_consents(self):
        with patch("app.dojo_install.local_prefix") as docker:
            for options in ({},{"consent":True},{"allow_downloads":True}):
                with self.assertRaises(ValueError):
                    install(self.directory,PROJECT,**options)
            docker.assert_not_called()
        self.assertFalse((self.directory/"installation").exists())

    def test_project_resource_collision_blocks_start(self):
        run=Mock(return_value="existing")
        with self.assertRaises(ValueError):
            assert_fresh(["docker"],PROJECT,run=run)
        self.assertEqual(run.call_count,1)
        run=Mock(return_value="")
        assert_fresh(["docker"],PROJECT,run=run)
        self.assertEqual(run.call_count,7)

    def test_ps_ndjson_and_array_and_missing_service(self):
        rows=[{"Project":PROJECT,"Service":name,"State":"exited" if name=="initializer" else "running",
               "ExitCode":0} for name in SERVICES]
        self.assertEqual(len(parse_ps(json.dumps(rows),PROJECT)),7)
        self.assertEqual(parse_ps("\n".join(json.dumps(x) for x in rows),PROJECT)["initializer"]["state"],"exited")
        with self.assertRaises(ValueError):
            parse_ps(json.dumps(rows[:-1]),PROJECT)
        rows[0]["Project"]="unrelated"
        with self.assertRaises(ValueError):
            parse_ps(json.dumps(rows),PROJECT)

    def test_resource_failure_never_pulls(self):
        step=Mock()
        with patch("app.dojo_install.local_prefix",return_value=["docker"]), \
             patch("app.dojo_install.resources",return_value={"status":"insufficient_planning_budget"}):
            r=install(self.directory,PROJECT,consent=True,allow_downloads=True,step=step)
        self.assertEqual(r["phase"],"resource_preflight")
        self.assertEqual(r["status"],"incomplete")
        step.assert_not_called()
        self.assertTrue((self.directory/"installation/receipt.json").is_file())

    def test_complete_fake_install_and_no_second_install(self):
        step=Mock()
        states={n:{"state":"exited" if n=="initializer" else "running","exit_code":0} for n in SERVICES}
        with patch("app.dojo_install.local_prefix",return_value=["docker"]), \
             patch("app.dojo_install.resources",return_value={"status":"planning_budget_met"}), \
             patch("app.dojo_install.render",side_effect=lambda d,p,**kw:(d/"effective.json").read_bytes()), \
             patch("app.dojo_install.assert_fresh"),patch("app.dojo_install.assert_ports"), \
             patch("app.dojo_install.pinned_images",return_value={"fixture":"sha256:"+"c"*64}), \
             patch("app.dojo_install.runtime_binding",return_value={"fixture":"identity"}), \
             patch("app.dojo_install.running_ready",return_value={"services":states,"unauthenticated_api_status":401}):
            r=install(self.directory,PROJECT,consent=True,allow_downloads=True,step=step,
                      measure=lambda _:30*1024**3)
            self.assertEqual(r["status"],"local_pilot_running")
            self.assertFalse(r["production_approved"])
            self.assertEqual(step.call_count,2)
            self.assertEqual(step.call_args_list[0].args[0][-3:],["pull","--policy","missing"])
            self.assertEqual(step.call_args_list[1].args[0][-5:],
                             ["up","--detach","--no-build","--pull","never"])
            with self.assertRaises(FileExistsError):
                install(self.directory,PROJECT,consent=True,allow_downloads=True,step=step)
            self.assertEqual(step.call_count,2)

    def test_pinned_image_platform_and_digest_checked(self):
        source=json.loads((self.directory/"compose.json").read_text())
        def run(args):
            image=args[-1]
            return " ".join(json.dumps(x) for x in ["sha256:"+"c"*64,"linux","amd64",
                [image.split("@")[0]+"@"+image.split("@")[1]]])
        self.assertEqual(len(pinned_images(["docker"],source,run=run)),4)
        with self.assertRaises(ValueError):
            pinned_images(["docker"],source,run=lambda _:json.dumps("sha256:"+"c"*64)+' "linux" "arm64" []')


    def test_running_container_binding_rejects_public_ports(self):
        from app.dojo_install import runtime_binding
        source=json.loads((self.directory/"compose.json").read_text())
        image_ids={r["image"]:"sha256:"+"c"*64 for r in source["services"].values()}
        names=sorted(SERVICES)
        ids={name:("%064x"%(i+1)) for i,name in enumerate(names)}
        public=False
        def run(args):
            if "ps" in args:
                return ids[args[-1]]
            name=next(k for k,v in ids.items() if v==args[-1])
            ports={str(p["target"])+"/tcp":[{"HostIp":"0.0.0.0" if public else "127.0.0.1",
                                           "HostPort":p["published"]}]
                   for p in source["services"][name].get("ports",[])}
            values=[ids[name],image_ids[source["services"][name]["image"]],
                    {"com.docker.compose.project":PROJECT,"com.docker.compose.service":name},
                    ports,False,PROJECT+"_default"]
            return " ".join(json.dumps(v) for v in values)
        self.assertEqual(len(runtime_binding(["docker"],self.directory,PROJECT,source,image_ids,run=run)),7)
        public=True
        with self.assertRaises(ValueError):
            runtime_binding(["docker"],self.directory,PROJECT,source,image_ids,run=run)
