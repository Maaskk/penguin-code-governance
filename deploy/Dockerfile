FROM python:3.12-slim
RUN pip install --no-cache-dir fastapi==0.115.12 uvicorn==0.34.3 && mkdir /state && chown 65534 /state
WORKDIR /app
COPY deploy/server.py deploy/store.py deploy/accounts.py deploy/workspace.py deploy/workspace.html app/agents.py app/review.html ./
USER 65534
CMD ["uvicorn","server:app","--host","0.0.0.0","--port","8080"]
