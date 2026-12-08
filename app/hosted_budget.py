"""Private, experiment-wide hosted request reservations. No network here."""
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3


class BudgetError(RuntimeError):
    pass


RESERVED_TOKENS = 4096
GROQ_MODEL = 'qwen/qwen3.8-27b'


def allowed_model(model):
    if model == GROQ_MODEL:
        return os.getenv('APPSEC_GROQ_FREE_CONFIRMED') == 'yes'
    return bool(re.fullmatch(r'[A-Za-z0-9._-]+/[A-Za-z0-9._-]+:free', model))


def settings(model):
    path = os.getenv('APPSEC_HOSTED_LEDGER', '')
    limit = os.getenv('APPSEC_HOSTED_MAX_REQUESTS', '1')
    if (os.getenv('APPSEC_HOSTED_OPT_IN') != 'yes' or not path or
            limit not in ('1', '2', '3', '4') or
            not allowed_model(model)):
        raise BudgetError('hosted_budget_unconfigured')
    path = Path(path).expanduser()
    if not path.is_absolute() or not path.parent.is_dir() or path.parent.is_symlink() or path.parent.stat().st_mode & 0o077:
        raise BudgetError('private_ledger_directory_required')
    return path, int(limit)


@contextmanager
def reservation(model, body):
    path, limit = settings(model)
    payload = json.dumps(body, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    cap = 'max_completion_tokens' if model == GROQ_MODEL else 'max_tokens'
    other_cap = 'max_tokens' if model == GROQ_MODEL else 'max_completion_tokens'
    if len(payload) > 2048 or body.get('model') != model or body.get(cap) != 50 or other_cap in body:
        raise BudgetError('request_budget_invalid')
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
    except FileExistsError:
        pass
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise BudgetError('private_ledger_required')
    with closing(sqlite3.connect(path, timeout=15)) as db:
        db.execute('PRAGMA synchronous=FULL')
        with db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS budget (id INTEGER PRIMARY KEY CHECK(id=1), model TEXT NOT NULL, request_limit INTEGER NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS requests (id INTEGER PRIMARY KEY, digest TEXT NOT NULL, status TEXT NOT NULL, reserved_tokens INTEGER NOT NULL, prompt_tokens INTEGER, completion_tokens INTEGER)')
            db.execute('INSERT OR IGNORE INTO budget VALUES (1,?,?)', (model, limit))
            if db.execute('SELECT model,request_limit FROM budget WHERE id=1').fetchone() != (model, limit):
                raise BudgetError('budget_contract_changed')
            count, blocked = db.execute("SELECT COUNT(*), COALESCE(SUM(status!='completed'),0) FROM requests").fetchone()
            if blocked or count >= limit:
                raise BudgetError('budget_exhausted_or_uncertain')
            cursor = db.execute('INSERT INTO requests(digest,status,reserved_tokens) VALUES (?, ?, ?)',
                                (hashlib.sha256(payload).hexdigest(), 'in_flight', RESERVED_TOKENS))
            ident = cursor.lastrowid
        usage = {}
        try:
            yield usage
        except Exception:
            with db:
                db.execute("UPDATE requests SET status='failed' WHERE id=? AND status='in_flight'", (ident,))
            raise
        # BaseException intentionally leaves a durable uncertain reservation.
        counts = [usage.get(k) for k in ('prompt_tokens', 'completion_tokens')]
        counts = [v if type(v) is int and 0 <= v <= 2**31-1 else None for v in counts]
        with db:
            status = 'completed' if all(v is not None for v in counts) and sum(counts) <= RESERVED_TOKENS else 'usage_unverified'
            db.execute('UPDATE requests SET status=?,prompt_tokens=?,completion_tokens=? WHERE id=? AND status=\'in_flight\'',
                       (status, *counts, ident))
        if status != 'completed':
            raise BudgetError('usage_unverified')
