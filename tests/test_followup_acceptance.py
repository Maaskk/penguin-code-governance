import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

from benchmark.dojo_diagnosis import diagnose,fields
from benchmark.followup_acceptance import followup
from benchmark.intelligence_preview import child_dependencies,PINS

PROJECT="penguin-dojo-pilot-test123"


class FollowupTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.cycle=self.root/"cycle"
        self.cycle.mkdir(mode=0o700)
        self.pilot=self.root/"pilot"

    def read(self,path):
        if path.name=="dojo_live.json":
            return {"status":"incomplete","phase":"prepare","reason":"ValueError",
                    "production_approved":False,"secret":"never show"}
        return {"schema":"appsec.product-cycle.v1","production_approved":False}

    def test_missing_pilot_is_read_only(self):
        bind=Mock()
        result=diagnose(self.cycle,self.pilot,PROJECT,read=self.read,bind=bind,runtime=True)
        self.assertFalse(result["directory_present"])
        self.assertEqual(result["prior_stage"]["phase"],"prepare")
        self.assertNotIn("never show",str(result))
        bind.assert_not_called()
        self.assertFalse(self.pilot.exists())

    def test_redaction_and_existing_attempt(self):
        self.pilot.mkdir(mode=0o700)
        (self.pilot/"installation").mkdir(mode=0o700)
        (self.pilot/"installation/receipt.json").write_text("{}")
        def read(path):
            if path.parent.name=="installation":
                return {"project":PROJECT,"production_approved":False,"status":"incomplete",
                        "phase":"pull_pinned_images","reason":"token=PRIVATE SECRET"}
            return self.read(path)
        r=diagnose(self.cycle,self.pilot,PROJECT,read=read)
        self.assertEqual(r["installation"]["phase"],"pull_pinned_images")
        self.assertNotIn("PRIVATE SECRET",str(r))
        self.assertTrue(r["attempt_directories_present"]["installation"])

    def test_historical_gate_blocks_preview_not_diagnosis(self):
        dojo=Mock(return_value={"status":"diagnosed_read_only"})
        preview=Mock()
        r=followup(self.root,self.cycle,self.pilot,PROJECT,"python",consent=True,
                   gate_check=Mock(side_effect=ValueError("private")),dojo_check=dojo,
                   preview_check=preview)
        dojo.assert_called_once()
        preview.assert_not_called()
        self.assertEqual(r["intelligence_preview"]["status"],"blocked")

    def test_independent_diagnosis_failure_does_not_block_preview(self):
        preview=Mock(return_value={"status":"verified_offline_preview"})
        r=followup(self.root,self.cycle,self.pilot,PROJECT,"python",consent=True,
                   gate_check=Mock(return_value={"status":"verified_historical_gate"}),
                   dojo_check=Mock(side_effect=ValueError("private")),preview_check=preview)
        self.assertEqual(r["status"],"intelligence_preview_verified")
        self.assertEqual(preview.call_args.kwargs["python"],"python")
        self.assertEqual(r["new_platform_regression_runs"],0)

    def test_explicit_consent(self):
        check=Mock()
        with self.assertRaises(ValueError):
            followup(self.root,self.cycle,self.pilot,PROJECT,"python",gate_check=check)
        check.assert_not_called()

    def test_child_pins_are_checked_in_actual_interpreter(self):
        import sys
        data={"isolated_venv":True,"dependencies":{name:{"required":pin,"installed":pin,"matches":True}
                                                   for name,pin in PINS.items()}}
        with patch("benchmark.intelligence_preview.subprocess.check_output",
                   return_value=json.dumps(data).encode()) as child:
            r=child_dependencies(sys.executable)
            self.assertTrue(all(row["matches"] for row in r.values()))
            self.assertEqual(child.call_args.args[0][1],"-I")
        data["isolated_venv"]=False
        with patch("benchmark.intelligence_preview.subprocess.check_output",
                   return_value=json.dumps(data).encode()):
            with self.assertRaises(ValueError):
                child_dependencies(sys.executable)


    def test_rendered_config_diagnostic_never_emits_credentials(self):
        from app.dojo_pilot_config import create
        from benchmark.dojo_diagnosis import configuration_diagnosis
        create(self.pilot,PROJECT,"docker.io/defectdojo/defectdojo-django@sha256:"+"a"*64,
               "docker.io/defectdojo/defectdojo-nginx@sha256:"+"b"*64)
        def drift(directory,project):
            doc=json.loads((directory/"compose.json").read_text())
            doc["services"]["uwsgi"]["environment"]["DD_SECRET_KEY"]="PRIVATE VALUE"
            return json.dumps(doc).encode()
        r=configuration_diagnosis(self.pilot,PROJECT,render_config=drift)
        self.assertEqual(r["phase"],"effective_validation")
        self.assertEqual(r["service_field_differences"],[{"service":"uwsgi","field":"environment"}])
        self.assertNotIn("PRIVATE VALUE",str(r))
        self.assertNotIn("DD_SECRET_KEY",str(r))

    def test_unverified_template_never_contacts_compose(self):
        from benchmark.dojo_diagnosis import configuration_diagnosis
        self.pilot.mkdir(mode=0o700)
        p=self.pilot/"compose.json"
        p.write_text("{}")
        p.chmod(0o600)
        render=Mock()
        r=configuration_diagnosis(self.pilot,PROJECT,render_config=render)
        self.assertEqual(r["phase"],"source_validation")
        render.assert_not_called()
