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
import re
from store import database


def derive(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)


REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


def validate_repos(repos):
    if not isinstance(repos,list) or len(repos)>1000 or not all(
        isinstance(repo,str) and len(repo)<=200 and REPO.fullmatch(repo)
        and all(part not in (".","..") for part in repo.split("/")) for repo in repos
    ) or len(set(repos))!=len(repos):
        raise ValueError("Invalid repository scope")
    return repos


def provision(username, role, password, repos=None):
    if not username or ":" in username or len(username) > 80 or role not in {"viewer", "reviewer"}:
        raise ValueError("Invalid username or role")
    if not 14 <= len(password) <= 256:
        raise ValueError("Choose a password of 14 to 256 characters")
    if repos is not None:
        validate_repos(repos)
    salt = secrets.token_bytes(16)
    digest = derive(password, salt)
    with database() as db:
        db.execute("INSERT OR REPLACE INTO users(name, role, salt, digest) VALUES (?,?,?,?)",
                   (username, role, salt, digest))
        if repos is not None:
            db.execute("INSERT OR REPLACE INTO scopes VALUES (?,?)", (username,json.dumps(repos)))


def authenticate(header, method):
    """One role/scope snapshot, rechecked after password derivation.

    A request is authorized at a point in time; not a guarantee against later
    concurrent revocation. Malformed stored scopes never become global access.
    """
    denied=(401,None,None,None)
    mode = os.getenv("PENGUIN_AUTH", "tunnel")
    if mode == "tunnel":
        return 200,"SSH team",None,None
    if mode != "accounts":
        return 503,None,None,None
    try:
        scheme, encoded = header.split(" ", 1)
        if scheme.lower() != "basic" or len(encoded) > 2048:
            return denied
        username, password = base64.b64decode(encoded, validate=True).decode().split(":", 1)
        if not 1<=len(username)<=80 or not 14<=len(password)<=256:
            return denied
    except (ValueError, UnicodeError, binascii.Error):
        return denied
    query=("SELECT u.role,u.salt,u.digest,s.repos FROM users u "
           "LEFT JOIN scopes s ON s.name=u.name WHERE u.name=?")
    with database() as db:
        row=db.execute(query,(username,)).fetchone()
    actual=derive(password,row[1] if row else bytes(16))
    if not row or not hmac.compare_digest(actual,row[2]):
        return denied
    with database() as db:
        current=db.execute(query,(username,)).fetchone()
    if current!=row or os.getenv("PENGUIN_AUTH","tunnel")!="accounts":
        return denied
    role=row[0]
    if role not in ("viewer","reviewer"):
        return 403,None,None,None
    if method not in {"GET","HEAD","OPTIONS"} and role!="reviewer":
        return 403,None,None,None
    try:
        repos=None if row[3] is None else validate_repos(json.loads(row[3]))
    except (ValueError,TypeError,RecursionError):
        return 403,None,None,None
    return 200,username,role,repos


def authorize(header, method):
    status,username,_,_=authenticate(header,method)
    return status,username


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Create a team login or rotate its password")
    parser.add_argument("username")
    parser.add_argument("role", choices=["viewer", "reviewer"])
    parser.add_argument("--repo", action="append", help="Limit this account to the named repository (repeatable)")
    args = parser.parse_args()
    provision(args.username, args.role, getpass.getpass("New password: "), args.repo)
