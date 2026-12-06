"""Serve the most recently published report behind the team's SSH tunnel."""
from pathlib import Path
import json
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

app = FastAPI(title="Penguin audit SAST orchestré multi-outils")
root = Path("/reports")

@app.get("/api/report")
def report():
    if not (root / "report.json").exists():
        raise HTTPException(404, "No report published")
    return json.loads((root / "report.json").read_text())

@app.get("/")
def dashboard():
    if not (root / "index.html").exists():
        raise HTTPException(404, "No report published")
    return FileResponse(root / "index.html", media_type="text/html")
