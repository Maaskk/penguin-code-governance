import copy
from pathlib import Path
import tempfile
import unittest

from app.dojo_config_guard import audit, DJANGO, SERVICES, VOLUMES, POSTGRES, VALKEY

PROJECT="penguin-dojo-pilot-test123"


class ConfigGuardTest(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.source=Path(t.name)
        settings=self.source/"docker/extra_settings"
        settings.mkdir(parents=True)
        self.doc={"name":PROJECT,"services":{s:{"networks":{"default":None},"environment":{}} for s in SERVICES},
                  "networks":{"default":{"name":PROJECT+"_default"}},
                  "volumes":{v:{"name":PROJECT+"_"+v} for v in VOLUMES}}
        services=self.doc["services"]
        for name in DJANGO:
            services[name]["image"]="docker.io/defectdojo/defectdojo-django@sha256:"+"a"*64
            services[name]["environment"]={"DD_DATABASE_URL":"postgresql://fixture:PRIVATE@postgres:5432/defectdojo",
                "DD_CELERY_BROKER_URL":"redis://valkey:6379/0","DD_CACHE_URL":"redis://valkey:6379/1"}
            services[name]["volumes"]=[{"type":"bind","source":str(settings),
                                       "target":"/app/docker/extra_settings","read_only":True}]
        services["uwsgi"]["environment"].update(DD_ALLOWED_HOSTS="127.0.0.1",DD_DEBUG="False")
        services["nginx"]["image"]="docker.io/defectdojo/defectdojo-nginx@sha256:"+"b"*64
        services["nginx"]["ports"]=[{"target":8080,"published":"18080","host_ip":"127.0.0.1"},
                                     {"target":8443,"published":"18443","host_ip":"127.0.0.1"}]
        services["postgres"]["image"]=POSTGRES
        services["valkey"]["image"]=VALKEY
        for name,volume,target in (("uwsgi","defectdojo_media","/app/media"),
                ("celeryworker","defectdojo_media","/app/media"),
                ("nginx","defectdojo_media","/usr/share/nginx/html/media"),
                ("postgres","defectdojo_postgres","/var/lib/postgresql/data"),
                ("valkey","defectdojo_redis","/data")):
            services[name].setdefault("volumes",[]).append({"type":"volume","source":volume,"target":target})

    def check(self,doc=None):
        return audit(doc if doc is not None else self.doc,self.source,PROJECT)

    def test_dedicated_shape_no_secrets_in_result(self):
        r=self.check()
        self.assertEqual(r["status"],"configuration_shape_verified")
        self.assertEqual(r["services"],7)
        self.assertEqual(r["dedicated_volumes"],3)
        self.assertNotIn("PRIVATE",str(r))
        self.assertFalse(r["production_approved"])

    def test_public_ports_and_database_exposure_rejected(self):
        for host in ("0.0.0.0","::","localhost",None):
            d=copy.deepcopy(self.doc)
            d["services"]["nginx"]["ports"][0]["host_ip"]=host
            with self.assertRaises(ValueError):
                self.check(d)
        self.doc["services"]["postgres"]["ports"]=[{"target":5432,"published":"5432","host_ip":"127.0.0.1"}]
        with self.assertRaises(ValueError):
            self.check()

    def test_shared_external_storage_and_network_rejected(self):
        for path in ("volumes","networks"):
            d=copy.deepcopy(self.doc)
            next(iter(d[path].values()))["external"]=True
            with self.assertRaises(ValueError):
                self.check(d)
        self.doc["volumes"]["defectdojo_media"]["name"]="production_media"
        with self.assertRaises(ValueError):
            self.check()

    def test_unpinned_and_mismatched_images_rejected(self):
        for value in ("defectdojo/defectdojo-django:latest",
                      "docker.io/defectdojo/defectdojo-django@sha256:"+"c"*64):
            d=copy.deepcopy(self.doc)
            d["services"]["uwsgi"]["image"]=value
            with self.assertRaises(ValueError):
                self.check(d)

    def test_unsafe_host_access_and_mount_rejected(self):
        for key,value in (("privileged",True),("network_mode","host"),("build",{"context":"."}),
                          ("devices",["/dev/sda"]),("use_api_socket",True)):
            d=copy.deepcopy(self.doc)
            d["services"]["uwsgi"][key]=value
            with self.assertRaises(ValueError):
                self.check(d)
        self.doc["services"]["uwsgi"]["volumes"][0]["read_only"]=False
        with self.assertRaises(ValueError):
            self.check()

    def test_remote_service_and_wildcard_hosts_rejected(self):
        for key,value in (("DD_DATABASE_URL","postgresql://x@external.example:5432/db"),
                          ("DD_ALLOWED_HOSTS","*"),("HTTPS_PROXY","https://external.example")):
            d=copy.deepcopy(self.doc)
            d["services"]["uwsgi"]["environment"][key]=value
            with self.assertRaises(ValueError):
                self.check(d)
