# Course defense evidence export

The accepted 2316c3a VPS experiment used two working hosted providers.
Five accepted responses, 2291 reported tokens, two tools. Zero/few-shot
pre-feedback 7/8, post-feedback 5/8; revision 7/8. The critic identified
two missing criteria, missed one and added four unnecessary ones.
The final model proposal was not fully supported. Do not replace its score.

The defense exporter replays copied SQLite databases for the accepted
offline and live experiments with provider invocation forbidden; recomputes
the baseline and objective scores, verifies input hashes, and publishes a
local HTML/Markdown evidence package. A separate evidence-authoritative
record reconciles scanner facts and source evidence with the proposal,
explicitly recording differences. These are deterministic corrections,
not additional LLM achievements. No automatic compliance or security
decision. No network, scanner runs, or new model requests. This is a
standalone defense view, not production workspace integration.
CodeQL and Hamza's modules are not accepted by this exporter.
