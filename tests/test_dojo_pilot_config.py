import json
import os
from pathlib import Path
import tempfile
import unittest

from app.dojo_pilot_config import create
from app.dojo_config_guard import audit,DJANGO

PROJECT="penguin-dojo-pilot-test123"
DJANGO_IMAGE="docker.io/defectdojo/defectdojo-django@sha256:"+"a"*64
NGINX_IMAGE="docker.io/defectdojo/defectdojo-nginx@sha256:"+"b"*64


class PilotConfigTest(unittest.TestCase):
    def test_private_config_and_distinct_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            a=root/"a";b=root/"b"
            result=create(a,PROJECT,DJANGO_IMAGE,NGINX_IMAGE)
            create(b,PROJECT+"b",DJANGO_IMAGE,NGINX_IMAGE)
            config=json.loads((a/"compose.json").read_text())
            second=json.loads((b/"compose.json").read_text())
            pwd=config["services"]["postgres"]["environment"]["POSTGRES_PASSWORD"]
            self.assertNotEqual(pwd,second["services"]["postgres"]["environment"]["POSTGRES_PASSWORD"])
            self.assertNotIn(pwd,str(result))
            self.assertEqual(a.stat().st_mode&0o777,0o700)
            self.assertEqual((a/"compose.json").stat().st_mode&0o777,0o600)
            self.assertEqual(result["status"],"prepared_not_started")
            self.assertEqual(audit(config,a,PROJECT)["status"],"configuration_shape_verified")
            for name in DJANGO:
                env=config["services"][name]["environment"]
                self.assertIn(pwd,env["DD_DATABASE_URL"])
                self.assertEqual(len(env["DD_CREDENTIAL_AES_256_KEY"]),32)
            self.assertEqual(result["container_mutations"],0)

    def test_no_overwrite_or_unpinned_images_or_duplicate_ports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for django,http,tls in (("defectdojo/defectdojo-django:latest",18080,18443),
                                    (DJANGO_IMAGE,18080,18080)):
                with self.assertRaises(ValueError):
                    create(root/"invalid",PROJECT,django,NGINX_IMAGE,http,tls)
                self.assertFalse((root/"invalid").exists())
            create(root/"ok",PROJECT,DJANGO_IMAGE,NGINX_IMAGE)
            with self.assertRaises(ValueError):
                create(root/"ok",PROJECT,DJANGO_IMAGE,NGINX_IMAGE)


    def test_generated_template_rejects_command_and_credential_drift(self):
        from app.dojo_pilot_config import validate_generated
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"pilot"
            create(root,PROJECT,DJANGO_IMAGE,NGINX_IMAGE)
            doc=json.loads((root/"compose.json").read_text())
            self.assertEqual(validate_generated(doc,root,PROJECT)["status"],"configuration_shape_verified")
            env=doc["services"]["initializer"]["environment"]
            self.assertEqual(len(env["DD_ADMIN_PASSWORD"]),48)
            self.assertEqual(len(env["DD_JIRA_WEBHOOK_SECRET"]),48)
            self.assertEqual(env["DD_TRACK_IMPORT_HISTORY"],"True")
            doc["services"]["uwsgi"]["entrypoint"]=["unexpected"]
            with self.assertRaises(ValueError):
                validate_generated(doc,root,PROJECT)

    def test_generated_template_rejects_inconsistent_database_credentials(self):
        from app.dojo_pilot_config import validate_generated
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"pilot"
            create(root,PROJECT,DJANGO_IMAGE,NGINX_IMAGE)
            doc=json.loads((root/"compose.json").read_text())
            doc["services"]["celeryworker"]["environment"]["DD_DATABASE_URL"]="postgresql://different@postgres:5432/defectdojo"
            with self.assertRaises(ValueError):
                validate_generated(doc,root,PROJECT)


    def test_parent_alias_preserves_exact_source_template(self):
        from app.dojo_pilot_config import validate_generated
        with tempfile.TemporaryDirectory() as tmp:
            parent=Path(tmp)/"real"
            parent.mkdir(mode=0o700)
            alias=Path(tmp)/"alias"
            alias.symlink_to(parent,target_is_directory=True)
            # An immediate symlink parent must remain rejected. macOS /var
            # is instead an ancestor alias of an actual private directory.
            with self.assertRaises(ValueError):
                create(alias/"rejected",PROJECT,DJANGO_IMAGE,NGINX_IMAGE)
            self.assertFalse((parent/"rejected").exists())
            actual=parent/"private"
            actual.mkdir(mode=0o700)
            root=alias/"private/pilot"
            create(root,PROJECT,DJANGO_IMAGE,NGINX_IMAGE)
            doc=json.loads((root/"compose.json").read_text())
            self.assertEqual(validate_generated(doc,root,PROJECT)["status"],
                             "configuration_shape_verified")
            self.assertEqual(doc["services"]["initializer"]["volumes"][0]["source"],
                             str(actual.resolve()/"pilot/docker/extra_settings"))
            self.assertEqual(validate_generated(doc,actual/"pilot",PROJECT)["status"],
                             "configuration_shape_verified")
