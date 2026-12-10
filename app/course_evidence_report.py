"""Evidence-authoritative course report; original LLM proposals are immutable."""
from html import escape
from .course_sast import expected,score,view_for,normalize,require
from .product_receipt import digest

def reconcile(row,outputs):
    """Separate scanner facts, model proposal, and deterministic review output."""
    require(outputs["feedback"]["status"]=="executed" and outputs["revision"]["status"]=="accepted",
            "Completed verified feedback and revision required")
    reference=expected(view_for(row),outputs["feedback"]["results"])
    require(reference["disagreement"]==row["V2"]["scanner_disagreement"]
            and reference["priority"]==row["V2"]["priority"]
            and reference["requirement"]==row["V2"]["asvs_requirement"]
            and reference["source_observation"] in row["V2"]["observations"]
            and reference["applicability"]==row["V2"]["applicability"]
            and reference["purpose"]==row["V2"]["security_purpose"],
            "Independent baseline evidence differs")
    raw=normalize("revision",outputs["revision"]["value"])
    original_score=score(raw,reference)
    changes={k:{"proposed":raw[k],"verified":v} for k,v in reference.items() if raw[k]!=v}
    return {"schema":"appsec.course-evidence-report.v1","case":row["case"],
            "baseline_sha256":digest(row),"feedback_sha256":digest(outputs["feedback"]),
            "original_model_proposal":raw,"original_model_score":original_score,
            "original_model_proposal_supported":not changes,
            "evidence_authoritative_record":reference,"deterministic_corrections":changes,
            "correction_kind":"deterministic_evidence_reconciliation_not_model_revision",
            "source_citation_ids":row["V2"]["citation_ids"],"review_required":True,
            "automatic_decisions":0,"production_approved":False}

def html_report(summary,record):
    """Offline, standalone, escaped defense view. No scripts or network assets."""
    e=lambda x:escape(str(x),quote=True)
    scores=summary["objective_evaluation"]["scores"]
    bars="".join(
        '<div class="metric"><span>'+e(name)+'</span><b>'+e(s["passed"])+'/8</b>'
        '<progress max="8" value="'+e(s["passed"])+'"></progress></div>'
        for name,s in scores.items())
    stages="".join('<tr><td>'+e(x["stage"])+'</td><td>'+e(x["provider"])+'</td><td>'+e(x["reported_model"])+'</td><td>'+e(x["total_tokens"])+'</td></tr>'
                   for x in summary["workflow"]["provider_attempts"])
    changes="".join('<tr><td>'+e(k)+'</td><td>'+e(v["proposed"])+'</td><td>'+e(v["verified"])+'</td></tr>'
                    for k,v in record["deterministic_corrections"].items()) or '<tr><td colspan="3">No differences</td></tr>'
    facts="".join('<tr><td>'+e(k)+'</td><td>'+e(v)+'</td></tr>' for k,v in record["evidence_authoritative_record"].items())
    citations="".join('<li><code>'+e(x)+'</code></li>' for x in record["source_citation_ids"])
    return '''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>AppSec | Course evidence</title><style>
*{box-sizing:border-box}body{margin:0;background:#0c1421;color:#e5edf7;font:15px/1.6 system-ui,sans-serif}main{max-width:1080px;margin:auto;padding:36px 22px}h1,h2{line-height:1.25}h1{font-size:2.4rem;margin:8px 0}h2{font-size:1.15rem}p{color:#a9b8ca}.tag{color:#82dbce;font:600 12px system-ui;letter-spacing:.12em}section{background:#152235;border:1px solid #2a3c52;border-radius:16px;padding:22px;margin:16px 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px}.big{font-size:2rem;font-weight:700;color:#82dbce}.metric{display:grid;grid-template-columns:1fr auto;gap:4px;margin:14px 0}progress{grid-column:1/-1;width:100%;accent-color:#48b8a6;height:12px}table{border-collapse:collapse;width:100%;font-size:.9rem}td,th{text-align:left;padding:10px;border-bottom:1px solid #2a3c52;overflow-wrap:anywhere}code{overflow-wrap:anywhere}footer{color:#a9b8ca} @media print{body{background:white;color:black}section{background:white;border:1px solid #bbb}p,footer,.tag,.big{color:#222}}
</style></head><body><main><div class="tag">PROJECT 24 / SAST ORCHESTRATION</div>
<h1>Verified agent investigation</h1><p>Public OWASP development case. Model proposals do not determine compliance.</p>
<div class="grid"><section><div class="big">'''+e(summary["workflow"]["accepted_model_responses"])+'''</div>Accepted live model responses</section>
<section><div class="big">'''+e(summary["workflow"]["reported_tokens"])+'''</div>Reported accepted-response tokens</section>
<section><div class="big">'''+e(record["original_model_score"]["passed"])+'''/8</div>Original revision score</section></div>
<section><h2>Model stages</h2><table><thead><tr><th>Stage</th><th>Provider</th><th>Model</th><th>Tokens</th></tr></thead><tbody>'''+stages+'''</tbody></table></section>
<section><h2>Objective assessment</h2>'''+bars+'''<p>Pre- and post-feedback criteria use different information. This is one development case, not a general accuracy measure.</p></section>
<section><h2>Independent evidence reconciliation</h2><table><thead><tr><th>Field</th><th>Model proposal</th><th>Verified fact</th></tr></thead><tbody>'''+changes+'''</tbody></table><p>The original score is preserved. Corrections are deterministic, not additional model successes.</p></section>
<section><h2>Evidence-authoritative review record</h2><table><tbody>'''+facts+'''</tbody></table><h3>Source citation IDs</h3><ul>'''+citations+'''</ul></section>
<footer>Human review required · No automatic security decision · No production approval · Offline evidence presentation, not the production workspace.</footer></main></body></html>'''
