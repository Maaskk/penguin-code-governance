# Frontend integration review

Application base c28ac7c. Hamza owns the reader, presentation and human collaboration. Ossama owns machine attestations. The following proposed inputs require team review before publication.

| Consumer | Required producer contract | Missing-input behavior |
| --- | --- | --- |
| Dependency inventory | Authorized run, repository, revision, artifact digest, CycloneDX version and bounded component page | Hide inventory until an authorized artifact is available |
| Remediation verification | Original observation identity, proposed change revision, verifying run, comparable scanner coverage and independent outcome | Human lifecycle and comments remain available |
| Release readiness | Immutable artifact, revision, environment, policy version, advisory or enforced mode and authoritative evaluation | Show policy unavailable |
| Policies and exceptions | Versioned scope, policy revision, approving reviewer, expiry, rationale and superseded version | Hide controls |
| Threat models | Human-authored asset/version, trust boundary, relation endpoints, author, revision and optimistic write version | Hide editor |
| DefectDojo | Fixed operator mapping, operation ID, artifact hash, scoped repository/revision, external IDs and redacted delivery receipt with uncertainty/reconciliation states | Await adapter-owner agreement |

Proposed release record, subject to engine-owner approval:

```json
{"schema":"release-evaluation.v1","repository":"example/service","revision":"<commit>","artifact_sha256":"<digest>","environment":"staging","policy_version":"<id>","mode":"advisory","outcome":"hold","evidence_ids":[]}
```

Human exception edits should compare the submitted version in the transaction. An immutable machine record should reject conflicting content for the same identity. Unauthorized scope must conceal records; absent inputs must remain distinguishable from a clean evaluation. No production migration is needed for the current read-only research or repository endpoints.

A later integration commit already contains an independently developed DefectDojo adapter. Coordinate the outbox boundary before enabling delivery on this branch.
