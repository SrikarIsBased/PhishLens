"""Accounts: password hashing, opaque session tokens (HttpOnly cookie), current-user dependencies.

No third-party crypto: hashlib.scrypt (memory-hard KDF) and secrets.token_urlsafe.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from datetime import timedelta

from fastapi import Depends, HTTPException, Request
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .config import SECRET_KEY, SESSION_DAYS
from .db import AuthSession, User, aware, get_db, utcnow

COOKIE = "pl_session"
_SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1, "maxmem": 64 * 1024 * 1024, "dklen": 32}
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
_KEY = (SECRET_KEY or secrets.token_hex(32)).encode()


# ---------- passwords ----------

def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, **_SCRYPT)
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return f"scrypt${_SCRYPT['n']}${_SCRYPT['r']}${_SCRYPT['p']}${b64(salt)}${b64(dk)}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, dk = stored.split("$")
        if algo != "scrypt":
            return False
        calc = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                              maxmem=_SCRYPT["maxmem"], dklen=len(base64.b64decode(dk)))
        return hmac.compare_digest(calc, base64.b64decode(dk))
    except (ValueError, TypeError):
        return False


_DUMMY_HASH = hash_password(secrets.token_hex(8))  # equalises timing for unknown emails


def validate_email(email: str) -> str:
    email = email.strip().lower()
    if len(email) > 254 or not _EMAIL_RE.match(email):
        raise HTTPException(422, "Enter a valid email address.")
    return email


def validate_password(pw: str) -> None:
    if not 10 <= len(pw) <= 128:
        raise HTTPException(422, "Password must be 10 to 128 characters.")
    if len(set(pw)) < 4:
        raise HTTPException(422, "Password is too simple.")


# ---------- sessions ----------

def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(db: Session, user: User) -> str:
    token = secrets.token_urlsafe(32)
    db.add(AuthSession(token_hash=_token_hash(token), user_id=user.id,
                       expires_at=utcnow() + timedelta(days=SESSION_DAYS)))
    db.execute(delete(AuthSession).where(AuthSession.expires_at < utcnow()))  # housekeeping
    db.commit()
    return token


def end_session(db: Session, token: str | None) -> None:
    if token:
        db.execute(delete(AuthSession).where(AuthSession.token_hash == _token_hash(token)))
        db.commit()


def optional_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    s = db.get(AuthSession, _token_hash(token))
    if s is None or aware(s.expires_at) < utcnow():
        return None
    return db.get(User, s.user_id)


def current_user(user: User | None = Depends(optional_user)) -> User:
    if user is None:
        raise HTTPException(401, "Please sign in.")
    return user


def admin_user(user: User = Depends(current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(403, "Admins only.")
    return user


def client_hash(ip: str) -> str:
    """Keyed hash of the client IP: lets us count guest scans without storing IPs."""
    return hmac.new(_KEY, ip.encode(), hashlib.sha256).hexdigest()[:32]


def find_user(db: Session, email: str) -> User | None:
    return db.scalar(select(User).where(User.email == email))
