# Native SAST function calling (course chapter 3)
The accepted deterministic cohort has 16 observations, eight contested
cases and eight verified syntax observations; applicability remains unknown.
This experiment selects the first case in the fixed sorted cohort, replays
the entire baseline, and offers two typed read-only functions. Signatures and
docstrings generate the function schemas. The Groq API receives native
tools/tool_choice, returns tool_calls, and the host validates name, arguments,
call id, duplicate/repeat constraints, budget and source binding. The host
executes locally and sends the normalized assistant call and tool result
with tool_call_id in the next request. Full bounded history and schemas are
sent each turn. At most two distinct tools and three model calls; stop is
allowed, with an explicit optional required-first benchmark. The last turn
has tool_choice none. Persistent reservations precede each provider call;
replay rechecks tools and never resends a provider call. Model output is not
a security decision. No raw source, file names or private case identifiers
leave the host. Scripted tests are not live model evidence. Native provider
support and live success must be measured separately.
See https://console.groq.com/docs/tool-use/local-tool-calling .
