"""Persistent local multi-stage control. A completed run still requires review.

Trusted worker and private SQLite storage only; digests are not authentication.
"""
from contextlib import closing
import hashlib
import json
import re
import sqlite3

STAGES = ('scan', 'investigate', 'associate', 'review')
MAX_BYTES = 8 * 1024 * 1024


def encode(value):
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    if len(raw) > MAX_BYTES:
        raise ValueError('Stage exceeds storage budget')
    return raw


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def advance(database, contract, execute, *, stages=STAGES):
    """Reserve at most one stage. Never automatically replay an uncertain call.

    One private database per execution. execute is trusted local worker code.
    """
    if (not isinstance(stages, tuple) or not 1 <= len(stages) <= 16 or
            not all(isinstance(s, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,40}", s) for s in stages)
            or len(set(stages)) != len(stages)):
        raise ValueError("Invalid stage contract")
    # Keep the legacy default contract bytes unchanged; custom order is bound.
    if stages != STAGES:
        contract = {"stage_order": list(stages), "execution_contract": contract}
    contract_bytes = encode(contract)
    with closing(sqlite3.connect(database, timeout=15)) as db:
        db.execute('PRAGMA synchronous=FULL')
        with db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS job (id INTEGER PRIMARY KEY CHECK(id=1), contract BLOB NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS stages (position INTEGER PRIMARY KEY, status TEXT NOT NULL, body BLOB, sha256 TEXT)')
            db.execute('INSERT OR IGNORE INTO job VALUES (1,?)', (contract_bytes,))
            if db.execute('SELECT contract FROM job WHERE id=1').fetchone()[0] != contract_bytes:
                raise ValueError('Execution contract changed')
            saved = db.execute('SELECT position,status,body,sha256 FROM stages ORDER BY position').fetchall()
            outputs = {}
            terminal = None
            for i, (pos, status, body, checksum) in enumerate(saved):
                if pos != i or i >= len(stages) or terminal is not None:
                    raise ValueError('Invalid stage sequence')
                if status == 'completed':
                    if not isinstance(body, bytes) or len(body) > MAX_BYTES or digest(body) != checksum:
                        raise ValueError('Stored stage digest mismatch')
                    outputs[stages[i]] = json.loads(body)
                elif status in ('in_flight', 'failed') and body is None and checksum is None:
                    terminal = status
                else:
                    raise ValueError('Invalid stage record')
            def summary(status):
                return dict(status=status, completed=list(outputs), review_required=True,
                            pending_stage=stages[len(outputs)] if len(outputs) < len(stages) else None,
                            outputs=outputs)
            if terminal:
                return summary(terminal)
            if len(outputs) == len(stages):
                return summary('review_ready')
            pos = len(outputs)
            db.execute('INSERT INTO stages VALUES (?,\'in_flight\',NULL,NULL)', (pos,))
        # The reservation is committed before a tool can run. Other workers
        # see in_flight and cannot launch the same stage.
        try:
            value = execute(stages[pos], json.loads(encode(outputs)))
            if not isinstance(value, dict):
                raise ValueError('Expected stage object')
            raw = encode(value)
        except Exception:
            with db:
                db.execute('UPDATE stages SET status=\'failed\' WHERE position=? AND status=\'in_flight\'', (pos,))
            return summary('failed')
        with db:
            changed = db.execute('UPDATE stages SET status=\'completed\',body=?,sha256=? WHERE position=? AND status=\'in_flight\'',
                                 (raw, digest(raw), pos)).rowcount
            if changed != 1:
                raise ValueError('Stage reservation changed')
        outputs[stages[pos]] = json.loads(raw)
        return summary('review_ready' if len(outputs) == len(stages) else 'paused')


def review_locations(association):
    """Produce unresolved security-purpose questions, not compliance decisions."""
    candidates = association['discovery_candidates']
    targets = association['configuration_investigations']
    observations = association['scanner_observations']
    items = []
    for link in association['links']:
        refs = set()
        for i in link['scanner_indices']:
            ref = observations[i].get('citation_id')
            if ref:
                refs.add(ref)
        for i in link['discovery_indices']:
            ref = candidates[i].get('citation_id')
            if ref:
                refs.add(ref)
        for i in link['configuration_indices']:
            for c in targets[i].get('evidence', {}).values():
                refs.add(c['id'])
        if link['relationship'] == 'ambiguous_location':
            question = 'Do these observations identify the same digest invocation?'
        elif link['relationship'] == 'evidence_incomplete' or not refs:
            question = 'Can the missing source evidence be established?'
        else:
            question = 'Does this digest serve a cryptographic security property at runtime?'
        items.append(dict(path=link['path'], line=link['line'], relationship=link['relationship'],
                          requirement='v5.0.0-11.4.1', status='insufficient_evidence',
                          question=question, citation_ids=sorted(refs), review_required=True))
    return dict(commit=association['commit'], mode='deterministic_review_questions',
                status='insufficient_evidence', review_required=True, items=items)
