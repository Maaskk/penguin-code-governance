import contextlib
import hashlib
import json
import os
import sqlite3
import sys
from pathlib import Path
from agents import audit

DB = Path(os.environ.get("AUDIT_DB", "/state/audit.db"))


@contextlib.contextmanager
def database():
    conn = sqlite3.connect(DB, timeout=10)
    try:
        with conn:
            conn.execute("CREATE TABLE IF NOT EXISTS reports (id TEXT PRIMARY KEY, body TEXT NOT NULL, published INTEGER NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, run TEXT, finding TEXT, kind TEXT, body TEXT)")
            conn.execute("CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, role TEXT NOT NULL, salt BLOB NOT NULL, digest BLOB NOT NULL)")
            yield conn
    finally:
        conn.close()


def publish(data, sequence=0):
    fields = ("title","repo","commit")
    if any(not isinstance(data.get(k),str) or len(data[k]) > 256 for k in fields):
        raise ValueError("Invalid report identity")
    tools=data["tools"]
    if not isinstance(tools,dict) or len(tools)>16 or any(v not in ("complete","incomplete") for v in tools.values()):
        raise ValueError("Invalid scanner status")
    rows=data["findings"]
    if not isinstance(rows,list) or len(rows)>10000:
        raise ValueError("Invalid findings")
    for row in rows:
        if not isinstance(row["line"],int) or row["line"] < 0 or row["tool"] not in tools:
            raise ValueError("Invalid evidence")
        for k in ("tool","rule","file","message","severity","state"):
            if not isinstance(row[k],str) or len(row[k])>8192:
                raise ValueError("Invalid evidence text")
    report=audit({k:data[k] for k in (*fields,"tools","findings")})
    key=hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()[:24]
    with database() as db:
        db.execute("INSERT INTO reports VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET published=max(published,excluded.published)",
                   (key,json.dumps(report),sequence))
    return key


def read(key=None):
    with database() as db:
        row=(db.execute("SELECT id,body FROM reports WHERE id=?", (key,)) if key else
             db.execute("SELECT id,body FROM reports ORDER BY published DESC,rowid DESC LIMIT 1")).fetchone()
        if not row:
            raise KeyError("Unknown scan")
        key, raw=row
        report=json.loads(raw)
        by_id={r["id"]:r for r in report["reviews"]}
        for finding,kind,body in db.execute("SELECT finding,kind,body FROM events WHERE run=? ORDER BY seq",(key,)):
            by_id[finding][kind]=json.loads(body)
        report["run_id"]=key
        return report


if __name__ == "__main__":
    raw=sys.stdin.buffer.read(8_000_001)
    if len(raw)>8_000_000:
        raise ValueError("Report too large")
    envelope=json.loads(raw)
    print(publish(envelope["report"],int(envelope.get("sequence",0))))
