# Research protocol and sources

The six Java misses are known development examples. Future rule, retrieval or model changes tested on these cases must be reported as development results. Keep frozen labels, scoring and benchmark case selection outside the agent workspace. The A1 development file manifest lists the 24 input files without truth labels. Public names, upstream comments and model pretraining still permit leakage. Namespace and hash every future development/validation/test manifest before seeing results. Group related Juliet variants and real-world repository/fix pairs together.

Record scanner-only results, union, grouping, single-agent and four-agent variants on identical attempted cases. Record false negatives, abstentions, failed jobs, excluded cases and reasons. Report strict and decided-only outcomes separately, plus tool-choice quality, evidence support, tokens, latency and requests. Evaluate whether the second tool adds detections. Sixteen digest alerts on this development subset yield six true-positive files for both individual tools and the union. Grouping changes workload, not recall here.

Primary references checked for these slices:

- [OWASP Benchmark](https://owasp.org/projects/benchmark) supplies the public suite. The custom single-category subset and metrics are ours.
- [NIST SARD](https://samate.nist.gov/SARD/test-suites/) is the source for the separate Juliet evaluation. No Juliet performance has been measured.
- [Building effective agents](https://www.anthropic.com/research/building-effective-agents) distinguishes fixed workflows from tool selection. Test the actual chosen action and its effect.
- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html) specifies rule-level defaults. Eight digest observations in the Semgrep raw artifact inherit error; PMD's eight use warning. The baseline importer converted all sixteen to warning. Corrected severity interpretation does not change case detection.
- [OWASP ASVS 5.0.0, V11](https://github.com/OWASP/ASVS/blob/5cf9b032440be53ce345ab3c130fda46ba1ce7a2/5.0/en/0x20-V11-Cryptography.md#L66) specifies the cryptographic-use requirement. The importer links to that release and records the source file digest. A literal alone leaves applicability unresolved.

The two handoff experiment archives were rerun outside the repository. Their logs are under r0. They test the supplied hypotheses on constructed examples. Reuse the counterexamples, then independently exercise them against real application interfaces. Cross-tenant authorization and multi-finding release approval remain outstanding.
