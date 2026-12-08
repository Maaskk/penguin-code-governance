FROM node:24-bookworm-slim AS frontend
WORKDIR /build/frontend
RUN npm install --global pnpm@11.25.0
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile --ignore-scripts
COPY frontend/src ./src
COPY frontend/index.html frontend/vite.config.ts frontend/tsconfig.json ./
RUN pnpm run build

FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir fastapi==0.115.12 uvicorn==0.34.3 && mkdir /state && chown 65534 /state
WORKDIR /app
COPY --from=frontend /build/deploy/frontend-dist ./frontend-dist
COPY docs/research/config-snapshot/scope docs/research/config-snapshot/metrics.json /docs/research/config-snapshot/
COPY deploy/server.py deploy/store.py deploy/accounts.py deploy/workspace.py deploy/integration.py deploy/workspace.html app/agents.py app/source_evidence.py app/hosted_receipt_schema.py app/review.html ./
USER 65534
CMD ["uvicorn","server:app","--host","0.0.0.0","--port","8080"]
