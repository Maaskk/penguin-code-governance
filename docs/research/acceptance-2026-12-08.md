# Consolidated acceptance record — 2026-12-08

User-provided Mac acceptance summary and terminal transcript for engine commit e27f66084253bd29c0be41dff9c0e4dccc2b8745, public BenchmarkJava cf1a3e951c25e07dee587d5d6f5474f22f81928c.

| Check | Offline | With --scan |
| --- | --- | --- |
| Python test modules | 56 | 56 |
| Python tests run | 301 | 301 |
| Python tests skipped | 0 | 0 |
| Passed acceptance steps | 78 | 78 |
| Failed | 0 | 0 |
| Blocked | 0 | 0 |
| Not requested | 4 | 3 |

Both returned offline_checks_passed. The second run's disjoint_sql step passed with --scan (the runner requires scanner_status=scored to exit zero). The subsequent user-provided handoff contains the measured scanner scores below. All 301 tests passed in both runs. Dashboard DOM, historical pair, memory import, historical/current dispatch and resumes, digest/SQL roles and resumes, both delegation tool paths, receipts, adaptive feedback/resume and DefectDojo dry run passed. No new hosted calls or live DefectDojo imports in these runs. No production readiness or held-out hybrid accuracy claim.

This records observed results at the stated revision, not subsequent implementation. Do not rerun all suites just to retrieve existing output; use read-only handoff collector on the completed --scan run.

## Handoff readback and consumer validation

At 8e191fccdecbd9fd51f59933582083a6cdc6eb01 the user ran eight consumer tests successfully (0 skipped) and collected the prior --scan acceptance result. This is 301 + 8 successful tests at two revisions, not one 309-test suite. Handoff SHA-256 a350622ae12e3061e9e17e1bef573f43a9752afd5e72689b3a62df3b2b1e77e4. The 40-case disjoint cohort has 20 positives and 20 negatives. Scanner artifact SHA-256 b06de52695b1c692cf33b6323ac22624b8ccdc0f6b06b46d364e06d227656aff.

| Rule | TP | FP | FN | TN | Precision | Recall | F1 | Accuracy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sqli-sink-control | 13 | 12 | 7 | 8 | .520 | .650 | .577778 | .525 |
| sqli-request-taint | 10 | 6 | 10 | 14 | .625 | .500 | .555556 | .600 |

The taint rule has six fewer false positives and three fewer true positives in aggregate. No paired overlap matrix was included for this cohort. Inventory: 25 JDBC calls, 15 framework calls, 11 constant conditions, nine constant character selectors, three local may-dependency witnesses. These witnesses are not vulnerability labels or independent classifier predictions. No hybrid F1 claim. Do not tune on this cohort and call it unseen afterward.

Real local delegation: BenchmarkTest00769.java line 58, dependency witness count 1, argument shape identifier, adaptive two tools executed, four unique citations, human review required. Both receipt envelopes validated. No new hosted call in this acceptance. Remaining live gates: explicitly authorized multi-tool model decision, live DefectDojo disposable-instance validation, coordinated application integration, release approval.

## Successful live multi-tool routing

Mac ebda1e03b84f333fb7aa30f69eb2feaba85b3cf0: focused gate 26/26 passed (7 provider, 8 schema, 11 task delegation). Repeated focused gate then one authorized Groq qwen/qwen3.8-27b request. Eight task candidates, one accepted model decision t1, coverage-gap case c1, trace_collection_to_sql. A2 delegated to A3, one local may-dependency witness (read line 53 to framework batchUpdate line 58) in BenchmarkTest00769.java, no scanner alert from either custom rule, four citations, A4 insufficient_evidence and human review. Same local prioritization, no superiority claim. Receipt effc10205a85204f4d4e073488a3831ada662143c638c825ed83c6b7f91f107e; request b5c20cde013beb43c9081a5fd9242e9333c833d269273c1b1d95d983c53d5060; task f548de6167720f56f90eff35bbf011d6a389a3386cc1763a507966711b6dcd9c; result 483c9ecb5e85bb8b4a3d4eafdf696081c90220db838063fcd7cc0bf934d90101. Ledger verified 225+12=237 tokens, no fallback or retry. Four recorded hosted experiments total 705 tokens. Public development evidence, not signed attestation or proof of exploitability. No more hosted requests needed for this gate.

## Workspace admission checkpoint

Mac 7db521e8aec8baebb835822ade1d0a9982e1e975: 30/30 tests (8 schema, 6 new admission, 4 hosted ingestion, 7 workspace API, 5 integration API), zero failures. In-process isolated API admitted 2 real local receipts and 1 hosted receipt, 3 idempotent replays, original usage 237 tokens. Scope denials verified; human decisions and legacy collections unchanged. No external publication or new hosted requests. Receipt digests 95add4050c27aa42c88a66b9a73985acfdf469229be3d4b167f546960d82312f, e8671229cf83f3e7d2f43115ddc127a46069aa60cf08b0567e8bedcf909ba606, effc10205a85204f4d4e073488a3831ada662143c638c825ed83c6b7f91f107e. This is not live deployment or frontend acceptance.

## Evidence-prioritized review results

Mac d994075fd3119fa21072dc0a7b66e5cf713b1662: 19/19 focused tests passed (5 ranking, 5 mocked local role adapter, 9 adaptive). Archived 40-case scanner b06de52695b1c692cf33b6323ac22624b8ccdc0f6b06b46d364e06d227656aff and fresh parse-only evidence reproduced (evidence b4893cfd4d1a334dff95833031bd02d2d4530d686c0b2bbe83ed5ca2b8a815bb). Equal budgets: 10 reviews scanner 7 positive/3 negative vs evidence 8/2; 20 reviews scanner 11/9 vs evidence 12/8. One changed slot at each budget, one identifier witness file, zero unflagged identifier witness files. This is exploratory ranking improvement, not new vulnerability discovery, statistical significance or classification accuracy. Adaptive control t1 -> t2, two distinct tools, four citations, review preserved; no real local model generation or hosted calls. New prospective policy is frozen at this revision, 100 cases excluding previous 140, budgets 25 and 50; results not yet observed.

## Prospective SQL confirmation

Mac 8567dca5cba4f4c5895317a037f30848ed74b9e4: 20/20 focused tests passed (4 confirmation, 5 ranking, 6 adapter, 5 reconciliation). Fresh pinned Semgrep scan of 100 cases (50 positive, 50 negative) disjoint from the previous 140 completed, artifact fc4b7eede97a19cfbf4225955fbe0f3478931cade19f48eb2c2515bcbe7c1c92. Frozen seven analysis files verified before/after. Inventory 70 JDBC and 30 framework calls, 35 constant conditions, 11 constant char selectors, five dependency witnesses.

| Rule | TP | FP | FN | TN | Precision | Recall | F1 | Accuracy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sink | 37 | 33 | 13 | 17 | .528571 | .74 | .616667 | .54 |
| taint | 32 | 23 | 18 | 27 | .581818 | .64 | .609524 | .59 |

Review budget 25: scanner 13 positive/12 negative, evidence 15/10, +2 positive, yield .52 -> .60, coverage .26 -> .30. Budget 50: scanner 30/20, evidence 32/18, +2 positive, yield .60 -> .64, coverage .60 -> .64. At both budgets three positive entrants displace one positive and two negatives. Three identifier witness files, all already flagged by at least one scanner. Zero unflagged identifier witnesses. No new vulnerability discovery, classification gain or statistical significance claim. The prior 40-case exploratory gain and this prospective disjoint gain are evidence of improved review prioritization for these cohorts. 240 distinct SQL cases total across development, exploration and confirmation. No new model request. DefectDojo reconciliation tests used fixtures, not a live server. Preserve the frozen policy and results; stop adding SQL cohorts for R1.

## Full R1 release-candidate regression

Mac b038c4799f34349062dcb5b2f2eeb7ce07c2b09e: 347 Python tests run, zero skipped, 86 acceptance steps passed, zero failed/blocked, four not requested. Offline checks passed. Docker and JDK available; Ollama CLI present but loopback metadata unavailable; Gitleaks image not configured; DefectDojo URL/token absent. No generation, new scan or external publication. This is the single-revision offline release checkpoint, not production approval.

## Focused R1 finishing checkpoint

Mac edfcb5601bff4a1b663c0fff9f48ec6060e1fca5: 29/29 focused tests (6 adapter, 7 scope, 5 reconcile, 6 Gitleaks normalization, 5 finish runner), preflight passed. Verified saved b038c47 full acceptance summary SHA-256 242855aa6e97f40141600d2c7d1801a8434b80e4aaeeb9a166fd4b959df222af (347 tests, 86 passed steps). Twelve new test cases, not a single full 359-test run. No Gitleaks image, Ollama loopback unavailable, no DefectDojo URL/token. No live acceptance or production approval. No need to repeat the focused suite just to provision optional public artifacts.

## Local integration activation

Mac e1acf4bff28845c6b7696e0811825b9a920480fd: real pinned Gitleaks image sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f downloaded and synthetic smoke passed. Two selected files, one observation, positive detected and negative unflagged. Fixture commit ee460f1061bf7e6303259a563d0292a59e932581, policy SHA-256 a5286e985978879757447b6c21c78384e6f8620a3f0e4f12ca63503b19b311f3, sanitized SARIF SHA-256 029f01d48f73909df31b58c9c9a33ff743016255e0851a099e101ad827d9a486. No real credential detection accuracy claim, no automatic PR gate. Ollama startup/local-only verification failed before model invocation; cause requires ollama.log, no generation or hosted requests. DefectDojo not configured. Production not approved.

## VPS inventory

Operator inventory: SSH 2222 working; 4 vCPU, 7.8 GiB RAM, 2.9 GiB available, 28 GB free. Live reports HTTP 200, penguin-model Ollama 0.12.6, qwen2.5:0.5b installed (397 MB, prefix a8b0c5157701), 1200m/1 CPU, no explicit OLLAMA_NO_CLOUD. Jannate container and image removed by operator; no attached mounts/named volumes found; exact two remaining directories identified; available RAM 3.0 GiB. No inference or deployment yet. VPS-only model operation requested.

## First VPS-only model experiment

Mac/VPS 68262536de8cfe618b35db838f6a22c6877574c5: 18/18 focused tests; TP directories removed; isolated Ollama 0.12.6 worker with existing qwen2.5:0.5b digest a8b0c51577010a279d933d14c2a8ab4b268079d44c5c8830c0a93900f1827c67 performed one accepted A2 stop decision, 330 local tokens, zero evidence tools/citations, no second model call. Review preserved, completed replay no additional calls, zero hosted requests, dashboard HTTP 200, existing containers retained, 3.0 GiB available. Transport and abstention verified; useful collaboration not demonstrated. Do not erase or recast as multi-role success.

## Final R1 VPS comparison and provider metadata

37b1d3131195c63a2b0721e8812a37c0d7d6a866: all three focused suites passed. Compact-menu-v2 comparison completed four runs. 0.5B coverage and argument goals both stopped (218,219 tokens). 1.5B both chose t5 trace_collection_to_sql and then stopped (339,340 tokens); two role decisions each, one tool each, zero citations. Six model decisions, two tools, 1116 local tokens, no hosted requests; all replays no work; dashboard 200. No useful evidence or goal-sensitive selection demonstrated. SyntaxWarning break in finally observed. Preserve results, stop further small-model experiments for R1. Operator metadata checks returned HTTP 200 for OpenRouter (free tier true, key limit and usage zero), Gemini, Groq, Alibaba. Metadata success is not live generation. Alibaba exposed key requires rotation; no free-quota proof or generation. OpenRouter free inference not yet tested. No keys recorded.

## Provider catalog readback

Mac eda769ed3d3ef5d3aff0ec08a47e126abd3031a5: four provider metadata HTTP 200, OpenRouter free tier true, usage/limit/remaining zero, eleven advertised zero-price :free text models, all advertised tools, four structured outputs. Catalog discovery only, zero inference requests, no inference eligibility or quota guarantee. Groq remains previously live verified; Gemini, OpenRouter generation unverified, Alibaba generation gated. Keep existing zero-limit OpenRouter key; exposed Alibaba key must be rotated. No credentials recorded.

## B1 actual catalog acceptance

075a7ee80ea8d32e3fc5dc5b702a5363e5a8d627: 47/47 focused tests, seven public source imports parsed, 3148 records, snapshot 33d06b22706ddcc2cc76bc268f31e6dba9973e70fbb93d5704af4ecbbd81a4f2. CWE 4.21 984, ASVS 5.0.0 345, KEV 2026.12.07 1815, NVD 1, EPSS 1, OSV 2. Seven representative lookups found, OSV alias matched. Prior SQL artifact 125 observations, zero explicit metadata, no new scan or inference. Native Trivy live not requested. Foundation acceptance passed; full public CVE mirror and broader scanner policy still open.

## CVE mirror and first B2 policy acceptance

bb3986ce916dccca0ad7a0e9e39e4108e9db935a: operator gate six suites 25/25 tests. Official 2026-12-08 midnight archive SHA-256 16ea7d4824a018194ae94c86c4fa562a30382adc31c0e7a183e56c15e4bc972d, imported 440277 records (420798 PUBLISHED, 19479 REJECTED); catalog snapshot 87b46218b80a615cb10ad78d33315dd80af7d269dc5fb97a3724c3c030af7002, 600121344 bytes. Prior B1 retained; Log4Shell has CVE List and NVD sources. Expanded policy SHA f3502ede7ea36753704e498c8e91c695026c72ed4d76d7ec40b98b549cec8144, two actual isolated Semgrep scans: 13/13 expected positive rules, zero corrected fixture alerts, 13 mapped rules covering nine CWE classes, SARIF no issues. This is structural synthetic acceptance, not real-world recall or precision. No inference, no deployment. Full NVD, CPE, CAPEC, OSV and dated EPSS enrichment remain open; no re-download of this accepted baseline needed.

## B2 dependency live acceptance

911b0ec7e3d465f0615544d96ab146c6ddee3d06: eight suites 33/33 tests; real Trivy and Trivy IaC complete on authored urllib3 1.26.5 same-base/head manifests; 2 SBOM components, 1 matching urllib3 component, 10 native CVE observations and 10 candidate exact-PURL links, verified artifact bundle. SBOM SHA f30437c1ba02575d98feb1da897a3be40119da17c4832d83c087eca6f38f3172; native JSON SHA 134842b9807e164ef3eed8eee8ba1305e5de10211a3593fcd788126d3a6f7ec2. No remediation test, no general accuracy claim, no model calls or production rollout.

## B2 Java and restricted secret acceptance

dd19700bd5e93a1d7e17c8174d839628b7895423: nine suites 40/40, actual two PMD runs (base 0, head 1 weak digest observation, both complete), actual two Gitleaks runs (base 0, head 1 synthetic marker, intentionally incomplete repository coverage). Both bundles independently verified, marker absent from report and ZIP members; cross-report source and assistance restriction tests passed. No inference or production deployment. PMD policy SHA 1b5d1fac4f490ad026343ad8df40b1d63ff2a237ec17d696706e5beeb809890a. Synthetic fixture only, not general accuracy.

## Bulk catalog partial acceptance

ac77a89: 24/24 focused tests; all 25 NVD annual feeds imported (440422 source records including rejected); EPSS 421025, CAPEC 615 (56 deprecated, one obsolete), full OSV archive downloaded 3308162102 bytes but failed member-count limit. Snapshot 4b79b79d4c3e046b546b19d4e3e6e305cd663a38ddb82cfb07f0c0bee768014d, 1933017088 bytes, total 1305487 source rows, not unique vulnerabilities. Six CAPEC patterns related to CWE-89. Preserve partial snapshot; no re-download of passed feeds. OSV full import remains blocked; use scoped ecosystem shards to progress. No inference.

## CERT-FR / OSV selected scope acceptance

ffc9a1057bba4d8da8020d00ff098ef6a4965917: 26/26 focused tests; 18066 avis, 403 alertes, 200+100 selected details captured with zero failures. PyPI 27226, npm 234251, Maven 7281 source records; 268760 total OSV rows including two old targeted rows. Snapshot 42fd4f531ee3d306038389bf2cf39cefd3fe38dd6f56e0edab7af314904f3d6e; 2558791680 bytes; 1592714 total source rows, not unique vulnerabilities. Log4Shell two CERT-FR links, one OSV link, CVE List and both NVD sources. No model or deployment. Historical details, other OSV ecosystems, CPE and ReCyF remain open.

## B3 runtime initial gate

693b512e550ba60bef1005ad4c6fda066712ba8b: six of seven suites reported passed; catalog API suite failed before the three archived-bundle runs. Source inspection identified the stale dispatch assertion (`not_unified_yet` versus `bounded_local_report_runtime_implemented`). The local traceback was not provided, so additional failures are not ruled out. Updated assertion and runner diagnostics; acceptance still pending. No catalog rebuild, scanner run or model request required.

## B3 deterministic product runtime acceptance

3ed73bd7a805b943877da4d444138d7a0be69dcb: all seven suites 33/33 tests; three verified four-stage runs against existing actual scanner artifacts and catalog. Dependency run 10 SARIF and 10 native observations, 20 separate review cases (not unique vulnerabilities), 74 catalog queries/48 hits, no deferred cases. Java 1 verified Git location, secret 1 restricted, 22 total unresolved review cases. All three replayed with zero new stages. No fresh scan, generation or production approval. Summary local product-b3-runtime-t2wyewt4. New hosted runtime revision invalidates old job runtime hashes; preserve old evidence and use new databases.

## B3 hosted gateway first acceptance

32cfc2a592e4308448cc78d87d4530a546627321: all seven suites 44/44 tests passed, four authenticated metadata responses HTTP 200, Groq A3 accepted one action, 167 prompt + 7 completion = 174 tokens, OSV exact follow-up found one previously seen record (zero additional), replay no new stages. OpenRouter Gemma free HTTP 429, no accepted generation, replay no new stages; 11 zero-price text model candidates discovered. Gemini and Alibaba not attempted because account-side free-only confirmation flags absent. Two generation attempts, one accepted, no automatic decisions. Local summary product-b3-providers-ed5miceg. Preserve these results separately from subsequent runtime revisions; no billing attestation. Added selected-provider continuation and unread-related-page task routing, pending acceptance.

## B3 provider continuation

618ce511ebc7b9818848ae368fb3aae9520856ad: seven suites 46/46 tests. Three generation attempts: OpenRouter liquid/lfm-3-1.7b:free HTTP404, Gemini gemini-2.5-flash-lite HTTP404, Alibaba qwen3.6-flash HTTP403. All metadata HTTP200, all runtime review_ready and replay without new stages; zero accepted responses or new records. Error body discarded by prior adapter; exact causes unknown. Preserve Groq earlier accepted 174 tokens. No paid fallback, no claim of zero billing attested. Do not retry providers in next gate. Added allowlisted diagnostics and strict one-to-one Trivy native/SARIF representation matching; actual archived-artifact acceptance pending.

## B3 dependency representation acceptance

6e5f8b8a1b6750931aa4e442e615044e04d5bbee: 46/46 focused tests, three four-stage workflows, 10 native/SARIF representation pairs -> 10 dependency cases (previously 20), 74 catalog queries and 48 hits, one Java verified source location and one restricted secret, all replays no new stages. No model or scanner requests. Local summary product-b3-runtime-jbckd501. New semantic/governance/API batch not yet executed.

## Governance initial gate

0f656281b684f691fb9002473af187ee4f089bb2: 13 of 14 suites reported passed, including Python/Java investigation and SQL read flow. Two product-review API tests errored before HTTP assertions because inherited WorkspaceAPI.setUp assigns self.payload (dict), shadowing the new test method payload. Renamed the helper to receipt_payload; no production behavior or assertions changed. Archived workflows and publication gate did not run. Acceptance remains pending. Local summary product-b3-runtime-0mez2cnz.

## B3 governance acceptance

c02b41284d0cf49e3497d9f4ed9cc862cdf01252: 71/71 tests in 14 suites; 3 complete four-stage runs, 10 paired dependency cases (74 catalog queries/48 hits), one Java syntactic observation and one restricted secret case. Three authenticated in-process workspace publications, all idempotent and cross-scope denied. No model or fresh scanner requests. Local summary product-b3-runtime-12l4h5ul. This validates the archived-artifact governance path, not production or fresh end-to-end scanning.

## Operational lifecycle acceptance

3fe38f33bfaf8fce1020678447f62a5c0ecdfc4f: 111/111 tests, 23 suites, zero skips, 24 fresh scanner invocations, seven completed stages, four local workspace publications. Introduced ordinary 12 cases/restricted 1; corrected ordinary 10/restricted 0. Three same-tool/rule/path observations not reobserved after source change; ten still reported. Persistent urllib3 candidate, 152 catalog queries/100 hits, three local synthetic SAST SARIF exports. Zero auto closures, model requests, external publications or replay scans. Synthetic deferred review, stale version denied, no cross-revision decision inheritance. Local summary product-operational-w3d16qzn. Bandit built image sha256:0c7bd774cb0a745cb8e8279867ae283ff6c210a23bac8e7f75acfd14f1b3283d. No live CI/DefectDojo or production approval.
