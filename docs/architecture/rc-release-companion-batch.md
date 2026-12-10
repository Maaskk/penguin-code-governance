# Release checkpoint after companion replay

Operator 7094a67: verified_retained_companion_evidence, private receipt
rc-final-companion.nsq9Y9tO/acceptance/receipt.json. Checkov raw base=0,
head=2, both complete; CKV_DOCKER_3 and CKV_DOCKER_2 at Dockerfile line 1.
Original core receipt SHA256 639f785505fcff3c0c40de414dd7af1a75e3e7944537240a8c566b932de9e914;
retry receipt SHA256 c5ea21bc9ca2bbeb079a853d7293b7e9ede17e4b014d350776487b43bb0770af.
OSV 20 raw records grouped to 10 aliases. Earlier Syft, Zizmor,
Conftest and OTel accepted on scoped fixture. No new scans or decisions.
CI run 48637723118 both Python environments passed.
I02/I03/I06/I07/I08/I11 individual scoped evidence accepted. Final
combined deployment acceptance still required, not another benchmark.

## Next batch — I05/I09/I10

Three bounded executable release profiles, kept separate from the ordinary
worker because they require trusted bytecode, a signing key or a live web
target. SpotBugs 4.9.3 + FindSecBugs 1.14.0 use the upstream combined CLI
archive and SHA256 from its release metadata, compile only the authored
fixture and parse exact source locations. SpotBugs LGPL-2.1, FindSecBugs
LGPL-3.0; review redistribution before packaging. Cosign 2.6.1
(Apache-2.0) is a pinned local-key test, not production signing;
in-toto Statement/v1 has a custom fixture predicate, not a SLSA assertion.
Transparency log explicitly not used. Signing keys are disposable and
destroyed. ZAP 2.17.1 (Apache-2.0) uses the official stable preparation
channel with version assertion and immutable local image identity;
internal Docker network, two ephemeral containers, no published port,
no active scan, no external target.

CI exercises these profiles independently and logs their receipts.
No new research benchmarks, no frontend changes. Tests/real CLI
compatibility must be checked before acceptance. Dependency-Track and
DefectDojo product integration, ScopeForge interface, Hamza MCP/Code as
Action, final CI/CD publication and VPS deployment still remain.

Upstream: https://github.com/find-sec-bugs/find-sec-bugs/tree/version-1.14.0/cli
https://github.com/sigstore/cosign/tree/v2.6.1/doc
https://www.zaproxy.org/docs/docker/baseline-scan/
