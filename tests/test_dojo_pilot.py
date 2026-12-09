import unittest
from unittest.mock import patch

from app.dojo_pilot import pilot, local_endpoint, TOOLS


class PilotTest(unittest.TestCase):
    def setUp(self):
        self.sent = {}
        self.calls = []
        self.scope = patch("app.dojo_pilot.scope_check", side_effect=self.scope_check).start()
        self.addCleanup(patch.stopall)
        patch("app.dojo_pilot.build_plan", side_effect=self.plan).start()
        patch("app.dojo_pilot.send_once", side_effect=self.send_once).start()
        patch("app.dojo_pilot.reconcile", side_effect=self.reconcile).start()

    def plan(self, job, tool, product, product_name, engagement, engagement_name, operation="import", test=None):
        return {"sha256": tool + operation, "payload": {"tool": tool, "operation": operation,
                "observations": 1, "test": test}}, b"synthetic"

    def scope_check(self, base, token, p, reader):
        self.calls.append(("scope", p["tool"]))

    def send_once(self, outbox, base, token, job, plan, *, read_scope, send):
        k = plan["sha256"]
        replayed = k in self.sent
        if not replayed:
            send()
            self.sent[k] = True
        return {"status": "acknowledged_needs_reconciliation", "replayed": replayed,
                "remote_write_attempts_this_invocation": int(not replayed)}

    def reconcile(self, outbox, base, token, job, plan, *, read_scope, read_import):
        p = plan["payload"]
        i = TOOLS.index(p["tool"]) + 1
        is_import = p["operation"] == "import"
        return {"status": "bound_history_observed", "test_id": i,
                "test_import_id": i if is_import else i + 10,
                "action_counts": {"created": int(is_import), "closed": 0, "reactivated": 0, "untouched": int(not is_import)},
                "action_identity_sha256": {"created": str(i) if is_import else "empty",
                                           "untouched": "empty" if is_import else str(i)}}

    def run_pilot(self, **kw):
        defaults = dict(mode="execute", base="http://127.0.0.1:8080", token="fixture",
                        outbox="private.sqlite", consent=True, send=lambda *a: None)
        defaults.update(kw)
        return pilot("job", 1, "product", 2, "engagement", **defaults)

    def test_dry_run_no_network_or_writes(self):
        r = self.run_pilot(mode="dry_run", consent=False)
        self.assertEqual(r["status"], "dry_run")
        self.assertEqual(len(r["plans"]), 3)
        self.scope.assert_not_called()
        self.assertEqual(self.sent, {})

    def test_scope_precedes_all_imports_and_replay_zero_writes(self):
        r = self.run_pilot(reimport=True)
        self.assertEqual(r["status"], "synthetic_lifecycle_verified")
        self.assertEqual(r["remote_writes_attempted"], 6)
        self.assertEqual(self.calls[:3], [("scope", t) for t in TOOLS])
        self.assertTrue(all(s["replay_zero_writes"] for s in r["steps"]))
        self.assertEqual(self.run_pilot(reimport=True)["remote_writes_attempted"], 0)

    def test_scope_failure_prevents_all_writes(self):
        self.scope.side_effect = ValueError("bad")
        r = self.run_pilot()
        self.assertEqual(r["status"], "incomplete")
        self.assertEqual(r["remote_writes_attempted"], 0)
        self.assertEqual(self.sent, {})

    def test_unexpected_history_stops_after_first_write(self):
        with patch("app.dojo_pilot.reconcile", return_value={"status": "unexpected_lifecycle_actions"}):
            r = self.run_pilot()
        self.assertEqual(r["status"], "incomplete")
        self.assertEqual(r["remote_writes_attempted"], 1)
        self.assertEqual(len(r["steps"]), 1)

    def test_uncertain_ack_stops_without_next_tool(self):
        with patch("app.dojo_pilot.send_once", return_value={"status": "uncertain_needs_reconciliation", "replayed": False}):
            r = self.run_pilot()
        self.assertEqual(r["status"], "incomplete")
        self.assertEqual(len(r["steps"]), 1)

    def test_consent_and_local_only(self):
        for base in ("https://example.org:443", "http://localhost:8080", "http://127.0.0.1",
                     "http://127.0.0.1:8080/path", "http://user@127.0.0.1:8080"):
            with self.assertRaises(ValueError):
                local_endpoint(base)
        with self.assertRaises(ValueError):
            self.run_pilot(consent=False)
        self.scope.assert_not_called()


    def test_reimport_same_count_different_identity_stops(self):
        original=self.reconcile
        def mismatch(*args,**kwargs):
            r=original(*args,**kwargs)
            if args[4]["payload"]["operation"]=="reimport":
                r["action_identity_sha256"]["untouched"]="different"
            return r
        with patch("app.dojo_pilot.reconcile",side_effect=mismatch):
            result=self.run_pilot(reimport=True)
        self.assertEqual(result["status"],"incomplete")
        self.assertEqual(result["remote_writes_attempted"],4)
