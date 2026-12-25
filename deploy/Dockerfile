FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir fastapi==0.115.12 uvicorn==0.34.3 && mkdir /state && chown 65534 /state
WORKDIR /app
COPY --chmod=0644 deploy/frontend_bundle.py deploy/session_api.py deploy/personal_audit.py deploy/github_access.py deploy/hosted_tools.py app/hosted_tool_contract.py deploy/operations_api.py deploy/service_connections.py deploy/audit_jobs.py deploy/server.py deploy/ingress.py deploy/store.py deploy/accounts.py deploy/workspace.py deploy/integration.py deploy/catalog_api.py deploy/product_review_api.py deploy/pr_api.py deploy/pr_store.py app/product_receipt.py app/product_governance.py app/dependency_correlation.py deploy/workspace.html app/vulnerability_metadata.py app/dependency_inventory.py app/secret_restrictions.py app/vulnerability_catalog.py app/role_tool_inventory.py app/agents.py app/source_evidence.py app/hosted_receipt_schema.py app/delegation_receipt_schema.py app/review.html app/course_admission.py app/review.py app/sarif_levels.py benchmark/planner/development-files.txt docs/research/r0/head-semgrep.sarif docs/research/r0/head-pmd.sarif ./
COPY --chmod=0644 deploy/model_operations.py ./
RUN mkdir -m 0755 /app/app
COPY --chmod=0644 app/provider_gateway.py app/durable_workflow.py ./app/
USER 65534
CMD ["uvicorn","server:app","--host","0.0.0.0","--port","8080"]
