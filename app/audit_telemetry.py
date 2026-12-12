"""Optional local OpenTelemetry SDK spans; no network exporter or source text."""
from contextlib import contextmanager
import json
import os
import re
import time

STAGES=("collect","correlate","investigate","report")
class Telemetry:
    def __init__(self,path):
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult
        from opentelemetry.sdk.resources import Resource
        self.file=os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"w")
        self.count=0
        self.failed=False
        owner=self
        class LocalExporter(SpanExporter):
            def export(self,spans):
                try:
                    for s in spans:
                        if owner.count>=10000:
                            raise ValueError("Telemetry budget exhausted")
                        c=s.context
                        row={"trace_id":f"{c.trace_id:032x}","span_id":f"{c.span_id:016x}",
                             "parent_span_id":f"{s.parent.span_id:016x}" if s.parent else None,
                             "name":s.name,"start_ns":s.start_time,"end_ns":s.end_time,
                             "status":s.status.status_code.name,"attributes":dict(s.attributes)}
                        owner.file.write(json.dumps(row,separators=(",",":"))+"\n")
                        owner.file.flush()
                        owner.count+=1
                    return SpanExportResult.SUCCESS
                except Exception:
                    owner.failed=True
                    return SpanExportResult.FAILURE
            def shutdown(self):
                owner.file.flush()
        self.provider=TracerProvider(resource=Resource({"service.name":"appsec-audit-worker"}))
        self.provider.add_span_processor(SimpleSpanProcessor(LocalExporter()))
        self.tracer=self.provider.get_tracer("appsec.audit")

    @contextmanager
    def job(self, job):
        if not re.fullmatch(r"[a-f0-9]{32}", job):
            raise ValueError("Invalid telemetry job")
        with self.tracer.start_as_current_span("audit.job", attributes={"audit.job_id": job},
                                               record_exception=False, set_status_on_exception=False):
            yield

    @contextmanager
    def stage(self,job,stage):
        from opentelemetry.trace import Status, StatusCode
        if stage not in STAGES or not re.fullmatch(r"[a-f0-9]{32}",job):
            raise ValueError("Invalid telemetry scope")
        span=self.tracer.start_span("audit."+stage,attributes={"audit.job_id":job,"audit.stage":stage})
        try:
            context = span.get_span_context()
            yield {"name": span.name, "trace_id": f"{context.trace_id:032x}",
                   "span_id": f"{context.span_id:016x}"}
        except BaseException:
            span.set_status(Status(StatusCode.ERROR))
            raise
        else:
            span.set_status(Status(StatusCode.OK))
        finally:
            # Do not record exception messages, input source, tokens or stack traces.
            span.end()

    def close(self):
        try:
            self.provider.shutdown()
        finally:
            self.file.close()
