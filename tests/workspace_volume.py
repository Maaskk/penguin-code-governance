"""Measure authenticated inbox reads against a disposable scoped database."""
import os
from pathlib import Path
import sqlite3
import statistics
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "app"), str(ROOT / "deploy")]
from fastapi.testclient import TestClient
import store
from accounts import provision
from server import app


def main():
    with tempfile.TemporaryDirectory() as tmp:
        store.DB = Path(tmp) / "volume.db"
        os.environ["PENGUIN_AUTH"] = "accounts"
        provision("volume", "viewer", "disposable-password", ["fixture/allowed"])
        for index in range(50):
            repo = "fixture/allowed" if index < 40 else "fixture/other"
            findings = [dict(tool="sample", file="sample.txt", line=line, rule="sample",
                             message="Authored sample", severity="note", state="New") for line in range(1, 51)]
            store.publish(dict(repo=repo, commit=format(index,"040x"), title="Volume fixture",
                               tools={"sample": "complete"}, findings=findings))
        times = []
        with TestClient(app, base_url="http://localhost") as client:
            for _ in range(9):
                start = time.perf_counter()
                result = client.get("/api/workspace/inbox/all?offset=750&limit=25",
                                    auth=("volume", "disposable-password"))
                times.append((time.perf_counter() - start) * 1000)
                result.raise_for_status()
                data = result.json()
                assert data["total"] == 2000 and len(data["items"]) == 25
                assert all(row["repo"] == "fixture/allowed" for row in data["items"])
        print(f"SQLite {sqlite3.sqlite_version}, 9 reads, median {statistics.median(times):.1f} ms, max {max(times):.1f} ms")


if __name__ == "__main__":
    main()
