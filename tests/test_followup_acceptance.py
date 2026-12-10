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


    def test_integration_private_failure_does_not_block_independent_dojo(self):
        from benchmark.integration_readiness import advance
        assessment=Mock(side_effect=ValueError("PRIVATE"))
        live=Mock(return_value={"status":"verified"})
        r=advance(self.root,self.cycle,self.pilot,(),consent=True,dojo=("d","p","j"),
                  gate_check=Mock(return_value={"status":"verified_historical_gate"}),
                  preview_check=Mock(return_value={"status":"verified_historical_preview"}),
                  assessment=assessment,install=live)
        self.assertEqual(r["private_assessment"]["status"],"incomplete")
        self.assertNotIn("PRIVATE",str(r))
        self.assertEqual(r["dojo"]["status"],"verified")
        live.assert_called_once_with("d","p","j",consent=True)

    def test_integration_bad_preview_blocks_private_but_not_dojo(self):
        from benchmark.integration_readiness import advance
        assessment=Mock()
        live=Mock(return_value={"status":"verified"})
        r=advance(self.root,self.cycle,self.pilot,(),consent=True,dojo=("d","p","j"),
                  gate_check=Mock(return_value={"status":"verified_historical_gate"}),
                  preview_check=Mock(side_effect=ValueError),assessment=assessment,install=live)
        self.assertEqual(r["private_assessment"]["status"],"blocked")
        assessment.assert_not_called()
        live.assert_called_once()

    def test_integration_no_consent_means_no_reads(self):
        from benchmark.integration_readiness import advance
        gate=Mock()
        with self.assertRaises(ValueError):
            advance(self.root,self.cycle,self.pilot,(),gate_check=gate)
        gate.assert_not_called()

    def test_historical_preview_logs_rechecked_not_just_receipt_status(self):
        from benchmark.integration_readiness import verify_preview,COUNTS,CANDIDATE,ENGINE
        from benchmark.intelligence_preview import SUITES
        folder=self.root/"historical"
        folder.mkdir(mode=0o700)
        logs=folder/"intelligence"
        logs.mkdir(mode=0o700)
        candidate={"status":"verified_additive_candidate","candidate_commit":CANDIDATE}
        doc={"schema":"appsec.intelligence-preview.v1","status":"verified_offline_preview",
             "candidate":candidate,"separate_interpreter":True,"production_approved":False,
             "archive":{"candidate_blobs_verified":28},"suites_passed":14,"suites_total":14,
             "tests_total":103,"model_requests":0,"remote_reads":0,"external_writes":0,
             "scanner_invocations":0,
             "dependencies":{k:{"required":v,"installed":v,"matches":True} for k,v in PINS.items()},
             "suites":[{"suite":suite,"tests":count,"passed":True,"exit_code":0}
                       for suite,count in zip(SUITES,COUNTS)]}
        outer={"schema":"appsec.followup-acceptance.v1","status":"intelligence_preview_verified",
               "intelligence_preview":doc,"historical_gate":{"engine_commit":ENGINE,"tests":269}}
        for name,value in (("receipt.json",outer),("intelligence_preview.json",doc)):
            path=folder/name
            path.write_text(json.dumps(value))
            path.chmod(0o600)
        for suite,count in zip(SUITES,COUNTS):
            path=logs/(suite+".log")
            path.write_text(f"Ran {count} tests in 0.1s\n\nOK\n")
            path.chmod(0o600)
        with patch("benchmark.integration_readiness.validate_candidate",return_value=candidate):
            r=verify_preview(folder)
            self.assertEqual(r["tests"],103)
            self.assertEqual(len(r["logs"]),14)
            (logs/(SUITES[0]+".log")).write_text("Ran 10 tests in 0.1s\n\nOK (skipped=1)\n")
            with self.assertRaises(ValueError):
                verify_preview(folder)
