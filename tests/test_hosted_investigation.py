import json
import os
import unittest
from unittest.mock import patch
from app import provider_gateway as gateway
from app.hosted_investigation import public_menu,request_for,choose_hosted,selected,TOOL_ORDER

PLAN={"tasks":[{"case":"private-case-"+str(i),"tool":tool,"reason":"private-reason"} for tool in TOOL_ORDER for i in range(4)]}
ENV={"APPSEC_HOSTED_OPT_IN":"yes","APPSEC_PUBLIC_BENCHMARK_CONSENT":"yes",
     "APPSEC_GROQ_FREE_CONFIRMED":"yes","GROQ_API_KEY":"fixture-secret"}

class HostedInvestigationTest(unittest.TestCase):
    def test_anonymous_menu(self):
        view,groups=public_menu(PLAN)
        raw=request_for(gateway.config("Groq"),view)
        self.assertNotIn(b"private",raw)
        self.assertEqual(len(groups),3)
        self.assertTrue(all(len(v)==3 for v in groups.values()))

    def test_feedback_changes_menu(self):
        view,_=public_menu(PLAN,{"message":{"tool":TOOL_ORDER[0]},
            "response":{"response":{"results":[{"observation":{"status":"projection_observed"}}]}}})
        self.assertEqual(len(view["choices"]),2)
        self.assertNotIn(TOOL_ORDER[0],[x["tool"] for x in view["choices"]])
        self.assertEqual(view["prior_outcomes"],[{"status":"projection_observed","count":1}])

    def test_request_rejects_extra_metadata(self):
        view,_=public_menu(PLAN)
        view["repository"]="private"
        with self.assertRaises(ValueError):
            request_for(gateway.config("Groq"),view)

    def test_free_opt_in_and_no_transport(self):
        view,_=public_menu(PLAN)
        with patch.dict(os.environ,{},clear=True),patch("app.hosted_investigation.http.client.HTTPSConnection") as conn:
            result=choose_hosted(gateway.config("Groq"),view)
            self.assertFalse(result["attempted"])
            conn.assert_not_called()

    def test_hosted_response_selects_real_group(self):
        cfg=gateway.config("Groq");view,groups=public_menu(PLAN)
        response={"model":cfg["model"],"choices":[{"finish_reason":"stop","message":{"content":"{\"action\":\"t2\"}"}}],
                  "usage":{"prompt_tokens":100,"completion_tokens":8,"total_tokens":108}}
        with patch.dict(os.environ,ENV,clear=True),patch("app.hosted_investigation.http.client.HTTPSConnection") as conn:
            connection=conn.return_value
            connection.getresponse.return_value.status=200
            connection.getresponse.return_value.read.return_value=json.dumps(response).encode()
            decision=choose_hosted(cfg,view)
            self.assertEqual(decision["status"],"accepted")
            self.assertEqual(selected(PLAN,view,groups,decision,"hosted",cfg,1)["tool"],TOOL_ORDER[1])
            connection.request.assert_called_once()
            self.assertNotIn(b"fixture-secret",connection.request.call_args.args[2])

    def test_no_retry_on_http_failure(self):
        view,_=public_menu(PLAN)
        with patch.dict(os.environ,ENV,clear=True),patch("app.hosted_investigation.http.client.HTTPSConnection") as conn:
            connection=conn.return_value
            connection.getresponse.return_value.status=429
            connection.getresponse.return_value.read.return_value=b"{}"
            decision=choose_hosted(gateway.config("Groq"),view)
            self.assertEqual(decision["status"],"failed_or_uncertain")
            connection.request.assert_called_once()

    def test_invalid_selection_rejected(self):
        cfg=gateway.config("Groq");view,groups=public_menu(PLAN)
        with self.assertRaises(ValueError):
            selected(PLAN,view,groups,{"status":"accepted","attempted":False,"action":"arbitrary",
                "request_sha256":None},"offline_policy",cfg,1)

    def test_stop_does_not_select(self):
        cfg=gateway.config("Groq");view,groups=public_menu(PLAN)
        self.assertIsNone(selected(PLAN,view,groups,{"status":"accepted","attempted":False,
            "action":"stop","request_sha256":None},"offline_policy",cfg,1))

    def test_http_200_invalid_usage_diagnostic(self):
        cfg=gateway.config("Groq");view,_=public_menu(PLAN)
        response={"model":cfg["model"],"choices":[{"finish_reason":"stop","message":{"content":json.dumps({"action":"t1"})}}],
                  "usage":{"prompt_tokens":100,"completion_tokens":51,"total_tokens":151}}
        with patch.dict(os.environ,ENV,clear=True),patch("app.hosted_investigation.http.client.HTTPSConnection") as conn:
            connection=conn.return_value
            connection.getresponse.return_value.status=200
            connection.getresponse.return_value.read.return_value=json.dumps(response).encode()
            decision=choose_hosted(cfg,view)
            self.assertEqual(decision["diagnostic"],{"category":"usage_contract_rejected"})
            self.assertEqual(decision["http_status"],200)
            self.assertIsNone(decision["action"])
            connection.request.assert_called_once()

    def test_transport_diagnostic_does_not_echo_exception(self):
        cfg=gateway.config("Groq");view,_=public_menu(PLAN)
        with patch.dict(os.environ,ENV,clear=True),patch("app.hosted_investigation.http.client.HTTPSConnection") as conn:
            conn.return_value.request.side_effect=TimeoutError("private-fixture-message")
            decision=choose_hosted(cfg,view)
            self.assertEqual(decision["diagnostic"],{"category":"transport_error","exception_type":"TimeoutError"})
            self.assertNotIn("private-fixture-message",json.dumps(decision))
            conn.return_value.request.assert_called_once()

    def test_hosted_environment_preserves_only_provider_and_ca_settings(self):
        from benchmark.hosted_investigation_acceptance import hosted_environment
        original=dict(ENV,SSL_CERT_FILE="/trusted/ca.pem",SSL_CERT_DIR="/trusted/certs",
                      HTTPS_PROXY="private-proxy",GITHUB_TOKEN="private-token",PYTHONPATH="other")
        result=hosted_environment(original)
        self.assertEqual(result,dict(ENV,SSL_CERT_FILE="/trusted/ca.pem",SSL_CERT_DIR="/trusted/certs"))

    def test_pending_counts_and_required_initial_menu(self):
        from app.hosted_investigation import allowed_actions
        view,_=public_menu(PLAN,require_initial=True)
        self.assertTrue(view["selection_required"])
        self.assertEqual([x["pending_tasks"] for x in view["choices"]],[4,4,4])
        self.assertEqual(allowed_actions(view),{"t1","t2","t3"})
        request_for(gateway.config("Groq"),view)

    def test_required_initial_stop_rejected(self):
        cfg=gateway.config("Groq");view,_=public_menu(PLAN,require_initial=True)
        response={"model":cfg["model"],"choices":[{"finish_reason":"stop","message":{"content":json.dumps({"action":"stop"})}}],
                  "usage":{"prompt_tokens":100,"completion_tokens":8,"total_tokens":108}}
        with patch.dict(os.environ,ENV,clear=True),patch("app.hosted_investigation.http.client.HTTPSConnection") as conn:
            connection=conn.return_value
            connection.getresponse.return_value.status=200
            connection.getresponse.return_value.read.return_value=json.dumps(response).encode()
            decision=choose_hosted(cfg,view)
            self.assertEqual(decision["status"],"failed_or_uncertain")
            self.assertEqual(decision["diagnostic"],{"category":"action_contract_rejected"})
            connection.request.assert_called_once()

    def test_second_round_can_abstain(self):
        from app.hosted_investigation import allowed_actions
        view,_=public_menu(PLAN,{"message":{"tool":TOOL_ORDER[0]},
            "response":{"response":{"results":[{"observation":{"status":"projection_observed"}}]}}},
            require_initial=True)
        self.assertFalse(view["selection_required"])
        self.assertIn("stop",allowed_actions(view))

    def test_hosted_outcome_distinction(self):
        from benchmark.hosted_investigation_acceptance import hosted_status
        base={"accepted_model_responses":1,"tool_executions":0,"decision_statuses":["accepted"],"decision_actions":["stop"]}
        self.assertEqual(hosted_status(base),"verified_hosted_abstention")
        self.assertEqual(hosted_status(dict(base,accepted_model_responses=0,decision_statuses=["failed_or_uncertain"],decision_actions=[None])),
                         "hosted_provider_failed_or_unavailable")
        self.assertEqual(hosted_status(dict(base,tool_executions=2,decision_statuses=["accepted","failed_or_uncertain"],decision_actions=["t1",None])),
                         "verified_hosted_partial")
        self.assertEqual(hosted_status(dict(base,tool_executions=2,decision_actions=["t1"])),
                         "verified_hosted_planner")
