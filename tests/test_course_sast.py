import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from app.course_sast import *
from benchmark.course_sast_acceptance import scripted

ROW={"V1":{"scanner_observations":[{"tool":"semgrep","severity":"error"},{"tool":"pmd","severity":"warning"}],"priority":"error"}}
def source():
    return {"status":"syntactic_observation","observations":["weak_digest_named_call"],"citations":[{"id":"local"}]}
def configs():
    return {s:gateway.config("Groq") for s in MODEL_STAGES}

class CourseSastTest(unittest.TestCase):
    def test_plan_strict(self):
        p={"plan":[{"step":i,"description":DESC[t],"tool":t,"args":{"case":"c1"}} for i,t in enumerate(DESC,1)]}
        self.assertEqual(normalize("plan",p),p)
        for bad in ("shell", "inspect_digest_source"):
            q=json.loads(json.dumps(p)); q["plan"][1]["tool"]=bad
            with self.assertRaises(ValueError):
                normalize("plan",q)
    def test_scope(self):
        p={"plan":[{"step":i,"description":DESC[t],"tool":t,"args":{"case":"private"}} for i,t in enumerate(DESC,1)]}
        with self.assertRaises(ValueError):
            normalize("plan",p)
    def test_strict_bool(self):
        x=expected(view_for(ROW)); x["review_required"]="true"
        with self.assertRaises(ValueError):
            normalize("zero_shot",x)
    def test_scoring(self):
        x=expected(view_for(ROW)); y=dict(x,applicability="applicable")
        self.assertEqual(score(y,x)["issues"],["applicability"])
    def test_four_dialects(self):
        with patch.dict("os.environ",{"APPSEC_ALIBABA_WORKSPACE_ID":"fixture"}):
            for provider in gateway.PROVIDERS:
                cfg=gateway.config(provider); path,raw=request_for(cfg,"plan",view_for(ROW),{})
                self.assertNotIn(b"private",raw)
                body=json.loads(raw)
                if provider=="OpenRouter":
                    self.assertEqual(body["provider"]["max_price"]["request"],0)
                    self.assertFalse(body["provider"]["allow_fallbacks"])
                if provider=="Gemini":
                    self.assertIn("generationConfig",body)
    def test_gemini_parser(self):
        cfg=gateway.config("Gemini"); x=expected(view_for(ROW))
        data={"modelVersion":cfg["model"],"candidates":[{"finishReason":"STOP","content":{"parts":[{"text":json.dumps(x)}]}}],
              "usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":40,"totalTokenCount":140}}
        self.assertEqual(parse(cfg,"zero_shot",data)["value"],x)
    def test_replay(self):
        with tempfile.TemporaryDirectory() as t:
            db=Path(t)/"job.sqlite"
            args=(db,ROW,source)
            out=run(*args,mode="scripted_fixture",configs=configs(),chooser=scripted)
            self.assertEqual(out["status"],"review_ready")
            v=out["outputs"]["verify"]
            self.assertEqual(v["scores"]["revision_post"]["passed"],8)
            self.assertEqual(v["scores"]["zero_shot_pre"]["passed"],8)
            self.assertEqual(v["scores"]["zero_shot_post"]["passed"],6)
            self.assertEqual(v["tool_executions"],2)
            self.assertEqual(run(*args,mode="scripted_fixture",configs=configs(),chooser=lambda *_:self.fail("replay")),out)
    def test_failed_provider_stops(self):
        def fail(*_):
            return {"status":"not_attempted","attempted":False,"request_sha256":None}
        with tempfile.TemporaryDirectory() as t:
            out=run(Path(t)/"job.sqlite",ROW,source,mode="scripted_fixture",configs=configs(),chooser=fail)
            self.assertEqual(out["outputs"]["verify"]["status"],"incomplete_model_sequence")
            self.assertEqual(out["outputs"]["verify"]["tool_executions"],0)

    def test_course_gemini_model_migration(self):
        cfg=course_config("Gemini")
        self.assertEqual(cfg["model"],"gemini-3.5-flash-lite")
        self.assertEqual(gateway.config("Gemini")["model"],"gemini-2.5-flash-lite")
        path,raw=request_for(cfg,"zero_shot",view_for(ROW),{})
        self.assertEqual(path,"/v1beta/models/gemini-3.5-flash-lite:generateContent")
        self.assertEqual(json.loads(raw)["generationConfig"]["thinkingConfig"],{"thinkingLevel":"minimal"})
        with patch.dict("os.environ",{"APPSEC_HOSTED_OPT_IN":"yes","APPSEC_PUBLIC_BENCHMARK_CONSENT":"yes",
                                     "APPSEC_GEMINI_FREE_CONFIRMED":"yes","GEMINI_API_KEY":"fixture"},clear=True):
            self.assertEqual(gateway.readiness(cfg),"ready")

    def test_new_gemini_signature_not_retained(self):
        cfg=course_config("Gemini"); x=expected(view_for(ROW))
        data={"modelVersion":cfg["model"],"candidates":[{"finishReason":"STOP","content":{"parts":[
              {"text":json.dumps(x),"thoughtSignature":"opaque-not-retained"}]}}],
              "usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":40,"thoughtsTokenCount":2,"totalTokenCount":142}}
        result=parse(cfg,"zero_shot",data)
        self.assertEqual(result["value"],x)
        self.assertEqual(result["completion_tokens"],42)
        self.assertNotIn("opaque-not-retained",json.dumps(result))

    def test_rate_limited_prefix(self):
        from benchmark.course_sast_acceptance import continuation_prefix, REUSABLE
        summary={"accepted_model_responses":3,"provider_attempts":[{"stage":s} for s in (*REUSABLE,"critic")]}
        prior={"schema":"appsec.course-sast-acceptance.v1","status":"model_sequence_incomplete",
               "engine_commit":"5f6164557f4fc008bde8ab9a8f6b70c5361cd592","durable_replay_verified":True,
               "historical_evidence_unchanged":True,"workflow":summary}
        outputs={s:{"status":"accepted","attempted":True} for s in REUSABLE}
        outputs.update(feedback={"status":"executed"},critic={"status":"failed_or_uncertain","http_status":429},
                       revision={"status":"skipped"},verify=summary)
        out={"status":"review_ready","outputs":outputs}
        self.assertEqual(tuple(continuation_prefix(prior,out)),REUSABLE)
        outputs["critic"]["http_status"]=500
        with self.assertRaises(ValueError):
            continuation_prefix(prior,out)

    def test_forbidden_revision_prefix(self):
        from benchmark.course_sast_acceptance import continuation_prefix, REUSABLE, prior_routes
        stages=REUSABLE+("critic",)
        summary={"accepted_model_responses":4,"provider_attempts":[{"stage":s} for s in (*stages,"revision")]}
        prior={"schema":"appsec.course-sast-acceptance.v1","status":"model_sequence_incomplete",
               "engine_commit":"e924bb94935c897d0d7a5074efc0f2b439544b17","durable_replay_verified":True,
               "historical_evidence_unchanged":True,"workflow":summary,
               "continuation":{"reused_stages":list(REUSABLE),"critic_provider":"Groq","prior_failed_http_status":429}}
        outputs={s:{"status":"accepted","attempted":True} for s in stages}
        outputs.update(feedback={"status":"executed"},revision={"status":"failed_or_uncertain","http_status":403},verify=summary)
        out={"status":"review_ready","outputs":outputs}
        self.assertEqual(prior_routes(prior)["critic"],"Groq")
        self.assertEqual(tuple(continuation_prefix(prior,out)),stages)
        outputs["critic"]["attempted"]=False
        with self.assertRaises(ValueError):
            continuation_prefix(prior,out)

    def test_partial_objective_evaluation(self):
        from benchmark.course_sast_acceptance import partial_evaluation
        with tempfile.TemporaryDirectory() as t:
            def blocked(cfg,stage,path,raw):
                if stage=="revision":
                    return {"status":"not_attempted","attempted":False,"request_sha256":None}
                return scripted(cfg,stage,path,raw)
            result=run(Path(t)/"job.sqlite",ROW,source,mode="scripted_fixture",configs=configs(),chooser=blocked)
            evaluation=partial_evaluation(ROW,result["outputs"])
            self.assertEqual(evaluation["scores"]["zero_shot_pre"]["passed"],8)
            self.assertEqual(evaluation["scores"]["zero_shot_post"]["passed"],6)
            self.assertNotIn("revision_post",evaluation["scores"])
            self.assertEqual(evaluation["critic"]["correct"],2)
