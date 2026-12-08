# Release finishing and integration inspiration

Reviewed the public repos of f0rkr and deigott. DefectDojo fork is upstream application lifecycle, not evidence of an original agent platform. Devopsy is a Vue dashboard scaffold with sample data. Cloud-1 demonstrates automated reproducible Ansible/Compose deployment. Rogerx0 is a containerized pentest helper, not an LLM agent. Reuse ideas, not code: explicit lifecycle hierarchy, configuration checks before mutation, reproducible deployment, honest integration status. Do not import unreviewed third-party code or switch frontend technology.

New DefectDojo preflight verifies explicit product ID, engagement ownership and (reimport only) exact test ownership and Semgrep parser type before upload. The CLI now requires --product for --send; --check-scope is read-only. Existing outbox job key unchanged so previously reserved jobs cannot silently retry. Remote read failure or incompatible schema blocks before publication. This is based on documented API v2 relationships; no live server test yet, and remote state may change. No automatic discovery, creation, closure or retry.

Example only for an approved disposable instance with configured credentials and known IDs:
    python -m app.defectdojo_adapter ARCHIVE --product 7 --engagement 123 --check-scope

For reimport add --operation reimport --test 4. Use IDs from the approved instance, not these placeholders. Do not send to a shared demo. The product/engagement/test must be dedicated to public benchmark data. Live write still requires explicit consent, --send, and a persistent private outbox.

R1 finish runner checks the existing 347-test acceptance report, runs only changed integration tests, and discovers available trusted Gitleaks image digests and installed local model metadata. Optional synthetic Gitleaks and local model experiments run only with explicit flags and pre-existing prerequisites. No automatic pull, install, provider key use, remote publication, deployment or frontend mutation. Missing service is reported as blocked, not passed. Frontend and production remain independent team acceptance gates.
