import json
import os
import unittest
from unittest.mock import patch,Mock
from app.provider_gateway import config,choose,request_for,parse,tasks_for,followup,DEFAULTS,PROVIDERS
from app.durable_workflow import encode

EVENTS=[{"tool":"catalog."+k,"relation":True,"receipt_id":"a"*64,
         "records":[{"id":i,"source":"fixture","record_sha256":"b"*64}]} for k,i in (
             ("osv","GHSA-abcd-efgh-ijkl"),("certfr","CERTFR-2026-AVI-001"),("attack_patterns","CAPEC-66"))]
ENV={"APPSEC_HOSTED_OPT_IN":"yes","APPSEC_PUBLIC_BENCHMARK_CONSENT":"yes","APPSEC_GROQ_FREE_CONFIRMED":"yes",
     "APPSEC_GEMINI_FREE_CONFIRMED":"yes","APPSEC_ALIBABA_FREE_ONLY_CONFIRMED":"yes",
     "GROQ_API_KEY":"fixture","OPENROUTER_API_KEY":"fixture","GEMINI_API_KEY":"fixture","DASHSCOPE_API_KEY":"fixture",
     "APPSEC_ALIBABA_WORKSPACE_ID":"ws-fixture"}

def response(provider,action="t1"):
    content=json.dumps({"action":action})
    model=DEFAULTS[provider]
    if provider=="Gemini":
        return {"modelVersion":model,"candidates":[{"finishReason":"STOP","content":{"parts":[{"text":content}]}}],
                "usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":8,"totalTokenCount":108}}
    return {"model":model,"choices":[{"finish_reason":"stop","message":{"content":content}}],
            "usage":{"prompt_tokens":100,"completion_tokens":8,"total_tokens":108}}

class GatewayTest(unittest.TestCase):
    def test_four_adapters_and_redaction(self):
        with patch.dict(os.environ,ENV,clear=True):
            for provider in PROVIDERS:
                with self.subTest(provider=provider),patch("app.provider_gateway.http.client.HTTPSConnection") as conn:
                    server=conn.return_value
                    server.getresponse.return_value.status=200
                    server.getresponse.return_value.read.return_value=encode(response(provider))
                    r=choose(config(provider),tasks_for(EVENTS))
                    self.assertEqual(r["status"],"accepted")
                    self.assertEqual(r["total_tokens"],108)
                    self.assertEqual(r["action"],"t1")
                    server.request.assert_called_once()
                    raw=server.request.call_args.args[2]
                    self.assertNotIn(b"GHSA-",raw)
                    self.assertNotIn(b"CERTFR-",raw)
                    self.assertNotIn(b"CAPEC-66",raw)
                    self.assertNotIn(b"fixture",raw)
                    self.assertEqual(server.request.call_args.args[0],"POST")
                    if provider=="OpenRouter":
                        self.assertEqual(json.loads(raw)["provider"]["max_price"]["prompt"],0)
                        self.assertFalse(json.loads(raw)["provider"]["allow_fallbacks"])

    def test_free_controls_and_invalid_model(self):
        with patch.dict(os.environ,ENV,clear=True),patch("app.provider_gateway.http.client.HTTPSConnection") as conn:
            for provider,flag in (("Gemini","APPSEC_GEMINI_FREE_CONFIRMED"),("Alibaba","APPSEC_ALIBABA_FREE_ONLY_CONFIRMED")):
                with patch.dict(os.environ,{flag:"no"}):
                    r=choose(config(provider),tasks_for(EVENTS))
                    self.assertFalse(r["attempted"])
            with self.assertRaises(ValueError):
                config("OpenRouter","paid/model")
            conn.assert_not_called()

    def test_gemini_flash_lite_accepts_text_with_opaque_signature(self):
        model = "gemini-3.5-flash-lite"
        data = response("Gemini")
        data["modelVersion"] = model
        part = data["candidates"][0]["content"]["parts"][0]
        part["thoughtSignature"] = "opaque-provider-metadata"
        result = parse(config("Gemini", model), data, {"t1", "stop"})
        self.assertEqual(result["action"], "t1")
        self.assertEqual(result["total_tokens"], 108)
        self.assertNotIn("opaque-provider-metadata", json.dumps(result))
        part["functionCall"] = {"name": "unexpected"}
        with self.assertRaises(ValueError):
            parse(config("Gemini", model), data, {"t1", "stop"})

    def test_no_retry_on_failure(self):
        with patch.dict(os.environ,ENV,clear=True),patch("app.provider_gateway.http.client.HTTPSConnection") as conn:
            conn.return_value.getresponse.return_value.status=429
            r=choose(config("Groq"),tasks_for(EVENTS))
            self.assertEqual(r["status"],"failed_or_uncertain")
            self.assertTrue(r["attempted"])
            conn.return_value.request.assert_called_once()

    def test_bad_usage_and_action(self):
        with patch.dict(os.environ,ENV,clear=True):
            for provider in PROVIDERS:
                with self.assertRaises(ValueError):
                    parse(config(provider),response(provider,"arbitrary_command"),{"t1","stop"})
            bad=response("OpenRouter")
            bad["usage"]["cost"]=0.01
            with self.assertRaises(ValueError):
                parse(config("OpenRouter"),bad,{"t1"})
            bad=response("Groq")
            bad["usage"].update(completion_tokens=51,total_tokens=151)
            with self.assertRaises(ValueError):
                parse(config("Groq"),bad,{"t1"})

    def test_real_dispatch_contract_and_abstention(self):
        c=Mock()
        c.query.return_value={"snapshot":"snap","status":"found","total":1,"items":[{"id":"GHSA-abcd-efgh-ijkl","source":"osv"}]}
        with patch.dict(os.environ,ENV,clear=True),patch("app.provider_gateway.choose",return_value={"status":"accepted","action":"t1"}):
            r=followup(config("Groq"),EVENTS,c,"snap")
            c.query.assert_called_once_with("osv",exact="GHSA-abcd-efgh-ijkl",limit=3)
            self.assertEqual(r["lookup"]["parent_receipt"],"a"*64)
            self.assertEqual(r["applicability"],"not_assessed")
        c.reset_mock()
        with patch.dict(os.environ,ENV,clear=True),patch("app.provider_gateway.choose",return_value={"status":"accepted","action":"stop"}):
            self.assertIsNone(followup(config("Groq"),EVENTS,c,"snap")["lookup"])
            c.query.assert_not_called()

    def test_unread_pages_preferred_and_executed(self):
        event=dict(EVENTS[2],id="CWE-89",total=6,truncated=True,records=[
            {"id":"CAPEC-"+str(i),"source":"capec","record_sha256":"b"*64} for i in (1,2,3)])
        tasks=tasks_for([EVENTS[0],event])
        self.assertEqual(len(tasks),1)
        self.assertEqual(tasks[0]["operation"],"next_page")
        self.assertEqual(tasks[0]["offset"],3)
        c=Mock()
        c.related.return_value={"snapshot":"snap","status":"found","total":6,
                                "items":[{"id":"CAPEC-4","source":"capec"}]}
        with patch.dict(os.environ,ENV,clear=True),patch("app.provider_gateway.choose",return_value={"status":"accepted","action":"t1"}):
            r=followup(config("Groq"),[EVENTS[0],event],c,"snap")
        c.related.assert_called_once_with("attack_patterns","CWE-89",limit=3,offset=3)
        c.query.assert_not_called()
        self.assertEqual(r["lookup"]["additional_record_count"],1)
        self.assertEqual(r["lookup"]["operation"],"next_page")

    def test_no_page_without_explicit_truncation(self):
        task=tasks_for([dict(EVENTS[0],id="CVE-2021-44228",total=100,truncated=False)])[0]
        self.assertEqual(task["operation"],"repeat_exact")

    def test_error_diagnostics_do_not_retain_raw_text(self):
        from app.provider_gateway import error_diagnostic
        raw=encode({"error":{"code":"AllocationQuota.FreeTierOnly","message":"SECRET_FIXTURE"}})
        self.assertEqual(error_diagnostic(raw,403),{"category":"free_quota_exhausted_or_unavailable","known_code":"AllocationQuota.FreeTierOnly"})
        raw=encode({"error":{"code":404,"message":"No endpoints found matching your data policy SECRET_FIXTURE"}})
        self.assertEqual(error_diagnostic(raw,404),{"category":"no_matching_endpoint_reported"})
        raw=encode({"error":{"code":"SECRET_FIXTURE","message":"SECRET_FIXTURE"}})
        self.assertNotIn("SECRET_FIXTURE",json.dumps(error_diagnostic(raw,404)))
        self.assertEqual(error_diagnostic(b"x"*65537,403)["category"],"error_body_unavailable")
