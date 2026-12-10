# Course closure batch

Native Groq tool calling was accepted on 31b3605: 3 HTTP 200 decisions, 2 tools,
1367 tokens. This batch does not change that accepted implementation.

The new course workflow uses a Pydantic v2 plan with step, description, tool,
args, a bounded full-audit goal, zero/few-shot generation, deterministic
external evidence, separate critic and revision, and eight binary criteria.
Pre-feedback generation is scored against the pre-feedback reference; both
V1 and V2 are additionally scored against the post-feedback reference.
Added evidence and reflection are confounded; no causal improvement claim.
Two read-only tools are independent; order is model-generated within a
required full-audit plan. Single public development case, not independent
accuracy evaluation. No final model proposal becomes a security decision.
Parallel timing rechecks eight cases with one and two workers, one timing
each, not a statistical performance study.

Default scripted workflow consumes no inference. Explicit hosted single
provider or multi-provider routes: Groq plan, Gemini zero/few-shot,
OpenRouter critic, Alibaba revision. No fallback, no retry, preflight all
configured accounts. Existing pinned provider models and free-tier controls
are used. Verify availability; billing is not guaranteed by attestations.
OpenRouter requests use free model, no fallback, deny data collection and
zero price caps. Native tool calling remains Groq-only because that is the
accepted live implementation. All other new provider paths require live
acceptance. Environment variables are scoped to HTTPS calls.

CodeQL is separate: official CLI on Linux VPS, public pinned OWASP source
only, reduced original digest cohort, 2 threads, 4096 MB requested, 15 GiB
disk preflight, no build or upload. Read the logs; a partial database is not
a successful scan. Same-line matches are candidates, not rule equivalence
or detection accuracy. Full repository may require more than the VPS's
8 GB RAM. Official CLI license and bundle terms apply.

Remaining delivery boundary: Hamza's MCP/Code as Action/report evaluation
branch, integrated workspace/ASVS demo, independent labelled arbitration,
and final defense. Do not expand dependency scope or make new roadmaps.

## Batch launcher
Use scripts/course_closure.sh on the VPS with the public pinned checkout.
It executes all four test suites, recreates the baseline if no receipt was
provided, runs offline course acceptance, optionally the explicitly authorized
four-provider workflow, and optionally the independent CodeQL pilot. A provider
failure is reported and does not prevent the CodeQL phase. Each run has its own
private output directory. No provider key is printed. Use an isolated Python
venv with requirements-course.txt and requirements-intelligence.txt.

## VPS provider migration and resource guard
The original course run on d57b823 received a valid Groq plan (430 tokens)
and Gemini HTTP 404. The course now explicitly selects gemini-3.5-flash-lite
and uses thinkingLevel=minimal; the previous gateway default is preserved
for historical catalog requests. The new model is allowlisted, not an
automatic fallback. Existing consent controls remain required. Metadata
access alone does not establish free-tier generation eligibility.
CodeQL supports an explicit reduced pilot budget of 2048 MB / one thread
or 4096 MB / two threads, with 1024 MB additional available-memory reserve.
The CLI's RAM option is a target, not a hard OS memory limit. Use a separate
cgroup-limited process on the shared VPS. Low-memory runs may be incomplete.
No other services, containers, or volumes are deleted or stopped.

## Explicit continuation after OpenRouter HTTP 429
The 5f61645 VPS checkpoint has three accepted responses (Groq planning,
Gemini zero/few-shot), 1336 reported tokens and two verified tool executions.
Use --continue-from with that private checkpoint and --authorize-hosted
--multi-provider. The new job replays a copy of the completed prior SQLite
workflow without provider requests, checks receipt bindings and historical
file identity, then reuses the three accepted model decisions. It recomputes
local evidence. It attempts only critic and revision, with no automatic retry.
--critic-provider Groq is an explicit alternative, not an OpenRouter success.
Top-level model_requests counts new attempts; workflow totals include the
reused three responses. Original failure and prior receipt remain unchanged.

## Final-stage continuation
The e924bb9 checkpoint accepted the Groq critic after replaying the first three
responses, then Alibaba returned HTTP 403. An explicit continuation from that
checkpoint revalidates its saved durable workflow and reuses four accepted
responses. --critic-provider Groq --revision-provider Gemini requests only
one new model stage. Original OpenRouter 429 and Alibaba 403 remain failures,
not successful calls. Score available assessments and critic even if the last
provider fails; no missing revision score is invented. The two-provider
completion is a course workflow demonstration, not four-provider acceptance.
