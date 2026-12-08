import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "benchmark/planner"))
import provider
import run as planner


class PlannerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/"checkpoint.json"
        self.scope = {"mode":"scripted-test"}

    def scan(self, engine, raw):
        raw.write_text(json.dumps({"runs":[{"results":[]}]}))
        return planner.read_scan(raw)[1]

    def test_adaptive_retry_checkpoint_and_artifact_tampering(self):
        choices = []
        def choose(states, allowed):
            choices.append(states.copy())
            return ("pmd" if states["pmd"] != "parsed" else "semgrep"), {}
        def scan(engine, raw):
            if raw.name == "pmd-1.sarif":
                raw.write_text("{")
                return planner.read_scan(raw)[1]
            return self.scan(engine, raw)
        s = planner.drive(self.path, self.scope, scan, choose)
        self.assertEqual([c["pmd"] for c in choices], ["pending","incomplete","parsed"])
        self.assertEqual((s["calls"], s["status"]), (3,"parsed"))
        self.assertEqual(planner.drive(self.path,self.scope,scan,choose),s)
        self.assertEqual(len(choices),3)
        (self.path.parent/"pmd-2.sarif").write_text("{}")
        with self.assertRaisesRegex(ValueError, "evidence has changed"):
            planner.drive(self.path,self.scope,scan,choose)

    def test_model_stop_cannot_complete_coverage(self):
        s=planner.drive(self.path,self.scope,self.scan,lambda states,allowed:("stop",{}))
        self.assertEqual(s["status"],"stopped")
        self.assertEqual(s["attempts"],{"semgrep":0,"pmd":0})

    def test_uncertain_external_call_is_never_replayed(self):
        def crash(states, allowed):
            raise RuntimeError("simulated process loss")
        with self.assertRaises(RuntimeError):
            planner.drive(self.path,self.scope,self.scan,crash)
        s=planner.drive(self.path,self.scope,self.scan,crash)
        self.assertEqual((s["calls"],s["status"]),(1,"provider_in_flight"))
        with self.assertRaisesRegex(ValueError, "different execution"):
            planner.drive(self.path,{"mode":"changed"},self.scan,crash)

    def test_quota_errors_are_bounded_across_restarts(self):
        def exhausted(states,allowed):
            raise provider.Unavailable("quota_or_rate_limit")
        for _ in range(5):
            s=planner.drive(self.path,self.scope,self.scan,exhausted)
        self.assertEqual((s["calls"],s["status"]),(4,"budget_exhausted"))
        self.assertEqual(len(s["events"]),4)

    def test_free_only_transport(self):
        states={"semgrep":"pending","pmd":"pending"}
        with patch.dict(os.environ,{},clear=True), patch.object(provider.http.client,"HTTPSConnection") as connect:
            with self.assertRaises(provider.Unavailable):
                provider.choose(states,list(states))
            connect.assert_not_called()
            os.environ.update(OPENROUTER_API_KEY="fixture", APPSEC_PUBLIC_BENCHMARK_CONSENT="yes", APPSEC_FREE_MODEL="test/model")
            with self.assertRaises(provider.Unavailable):
                provider.choose(states,list(states))
            connect.assert_not_called()
            os.environ["APPSEC_FREE_MODEL"]="test/model:free"
            os.environ.update(APPSEC_HOSTED_OPT_IN="yes", APPSEC_HOSTED_LEDGER=str(self.path.parent / "budget.sqlite"), APPSEC_HOSTED_MAX_REQUESTS="3")
            reply=connect.return_value.getresponse.return_value
            reply.status=200
            reply.read.return_value=json.dumps({"choices":[{"message":{"content":'{"action":"pmd"}'}}],"usage":{"prompt_tokens":7,"completion_tokens":3}}).encode()
            self.assertEqual(provider.choose(states,list(states)),("pmd",{"prompt_tokens":7,"completion_tokens":3}))
            args=connect.return_value.request.call_args.args
            self.assertEqual(connect.call_args.args,("openrouter.ai",))
            body=json.loads(args[2])
            self.assertFalse(body["provider"]["allow_fallbacks"])
            self.assertEqual(set(body["provider"]["max_price"].values()),{0})
            self.assertNotIn("models",body)
            reply.status=429
            with self.assertRaisesRegex(provider.Unavailable,"quota_or_rate_limit"):
                provider.choose(states,list(states))
            reply.status=200
            reply.read.return_value=b'{"choices":[{"message":{"content":"{}"}}]}'
            with self.assertRaisesRegex(provider.Unavailable,"budget_exhausted_or_uncertain"):
                provider.choose(states,list(states))
            self.assertEqual(connect.call_count,2)
