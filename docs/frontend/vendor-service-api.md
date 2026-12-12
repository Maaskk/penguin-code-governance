# Vendor integrations for the Academic V1 frontend

All routes are same-origin under `/api/operations/`. Preserve the existing authentication, CSRF, and scope behavior. A reviewer also needs the operator's publication grant for the selected destination.

| Route | Input and expected behavior |
| --- | --- |
| `GET connections.get` | `tool=defectdojo` or `tool=dependency-track`. Returns the display label, credential presence, last verified readback, permitted repository mappings, and `publishable_mappings` for the current reviewer. No credentials or network addresses are returned. |
| `GET dojo.mapping` | Optional `mapping` from `connections.get`. Verifies the product type, product, engagement, and PMD SARIF test in DefectDojo. |
| `GET dojo.findings` | Optional `mapping` and `offset`. Reads findings scoped to the mapped test. |
| `GET dojo.reports` | Optional `mapping` and `offset`. Lists complete stored PMD attempts that can feed the selected test. |
| `POST dojo.publish` | `{mapping, report}` previews a PMD report reimport into the mapped test. After user confirmation, repeat with `preview_sha256`. Imports never enable automatic closing, reactivation, or creation of product context. |
| `GET dtrack.projects` | Optional `mapping`. Verifies the mapped Dependency-Track project and version and returns component readback. |
| `POST dtrack.sync` | `{mapping}` previews the exact approved SBOM. After user confirmation, repeat with `preview_sha256`. Repeat the confirmed request to poll an existing import. The UI never needs the upstream polling token. |
| `GET service.operations` | `kind=defectdojo` or `kind=dependency-track`, optional `offset`. Returns scoped operation records. |
| `GET service.operations/{id}` | Takes `kind` and reads the stored status and evidence for that operation. |

Use the mapping ID returned by the backend. Keep the preview hash local to the confirmation form. A hash mismatch is a 409 and requires reading a new preview. Clear the preview when the user changes its selection. Keep the same confirmed payload when polling.

Show `dispatching`, `acknowledged`, or `processing` as in progress. `confirmed` means the backend matched DefectDojo's import history or observed the approved Dependency-Track component set. `rejected` identifies a confirmed refusal. `uncertain` means an operator must reconcile upstream state before any new write to that target. A request timeout does not authorize another upload. Unavailable connection and repository-scope states remain explicit.

Production configuration is operator-only. `APPSEC_SERVICE_REGISTRY` points to the protected project and test mappings. Credentials can be supplied via `APPSEC_DOJO_API_TOKEN_FILE` and `APPSEC_DTRACK_API_KEY_FILE`. `APPSEC_APPROVED_BOMS` contains read-only files named `<sha256>.cdx.json` whose metadata matches the selected Dependency-Track version. `APPSEC_SERVICE_CA_FILE` can add a CA for a private HTTPS endpoint.
