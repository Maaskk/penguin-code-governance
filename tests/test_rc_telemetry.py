import json
import importlib.util
from pathlib import Path
import tempfile
import unittest
from app.audit_telemetry import Telemetry

@unittest.skipUnless(importlib.util.find_spec("opentelemetry") is not None,"Optional OpenTelemetry SDK not installed")
class TelemetryTest(unittest.TestCase):
    def test_job_spans_share_the_trace_and_match_the_export(self):
        try:
            from opentelemetry.sdk.trace import TracerProvider
        except ImportError:
            self.skipTest("Optional SDK not installed")
        with tempfile.TemporaryDirectory() as t:
            dest = Path(t) / "spans.jsonl"
            telemetry = Telemetry(dest)
            try:
                with telemetry.job("a" * 32):
                    with telemetry.stage("a" * 32, "collect") as collect:
                        pass
                    with telemetry.stage("a" * 32, "report") as report:
                        pass
            finally:
                telemetry.close()
            first, last, parent = [json.loads(line) for line in dest.read_text().splitlines()]
            self.assertEqual(collect["trace_id"], report["trace_id"])
            self.assertEqual(first["span_id"], collect["span_id"])
            self.assertEqual(last["span_id"], report["span_id"])
            self.assertEqual(first["parent_span_id"], parent["span_id"])
            self.assertEqual(last["parent_span_id"], parent["span_id"])

    def test_real_sdk_export_without_sensitive_exception(self):
        try:
            from opentelemetry.sdk.trace import TracerProvider
        except ImportError:
            self.skipTest("Optional SDK not installed")
        with tempfile.TemporaryDirectory() as t:
            dest=Path(t)/"spans.jsonl"
            telemetry=Telemetry(dest)
            try:
                with telemetry.stage("a"*32,"collect"):
                    pass
                with self.assertRaises(ValueError):
                    with telemetry.stage("a"*32,"report"):
                        raise ValueError("private source marker")
            finally:
                telemetry.close()
            raw=dest.read_text()
            self.assertNotIn("private source marker",raw)
            spans=[json.loads(x) for x in raw.splitlines()]
            self.assertEqual([x["status"] for x in spans],["OK","ERROR"])
            self.assertTrue(all(x["end_ns"]>=x["start_ns"] for x in spans))
