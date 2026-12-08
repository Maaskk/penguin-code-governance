"""Provision named users from inside the reports container."""
import argparse
import base64
import binascii
import getpass
import hashlib
import hmac
import json
import os
import secrets
from store import database


def derive(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)


def provision(username, role, password, repos=None):
    if not username or ":" in username or len(username) > 80 or role not in {"viewer", "reviewer"}:
        raise ValueError("Invalid username or role")
    if not 14 <= len(password) <= 256:
        raise ValueError("Choose a password of 14 to 256 characters")
    salt = secrets.token_bytes(16)
    digest = derive(password, salt)
    with database() as db:
        db.execute("INSERT OR REPLACE INTO users(name, role, salt, digest) VALUES (?,?,?,?)",
                   (username, role, salt, digest))
        if repos is not None:
            db.execute("INSERT OR REPLACE INTO scopes VALUES (?,?)", (username,json.dumps(repos)))


def authorize(header, method):
    mode = os.getenv("PENGUIN_AUTH", "tunnel")
    if mode == "tunnel":
        return 200, "SSH team"
    if mode != "accounts":
        return 503, None
    try:
        scheme, encoded = header.split(" ", 1)
        if scheme.lower() != "basic" or len(encoded) > 2048:
            return 401, None
        username, password = base64.b64decode(encoded, validate=True).decode().split(":", 1)
    except (ValueError, UnicodeError, binascii.Error):
        return 401, None
    with database() as db:
        row = db.execute("SELECT role,salt,digest FROM users WHERE name=?", (username,)).fetchone()
    actual = derive(password, row[1] if row else bytes(16))
    if not row or not hmac.compare_digest(actual, row[2]):
        return 401, None
    if method not in {"GET", "HEAD", "OPTIONS"} and row[0] != "reviewer":
        return 403, None
    return 200, username


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Create a team login or rotate its password")
    parser.add_argument("username")
    parser.add_argument("role", choices=["viewer", "reviewer"])
    parser.add_argument("--repo", action="append", help="Limit this account to the named repository (repeatable)")
    args = parser.parse_args()
    provision(args.username, args.role, getpass.getpass("New password: "), args.repo)
