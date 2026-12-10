"""/api/auth/* and /api/me/* endpoints."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .auth import (COOKIE, _DUMMY_HASH, create_session, current_user, end_session, find_user,
                   hash_password, validate_email, validate_password, verify_password)
from .config import ADMIN_EMAILS, COOKIE_SECURE, LOGIN_ATTEMPTS_PER_15MIN, SESSION_DAYS
from .db import AuthSession, Scan, User, get_db, iso
from .scans import scan_summary
from .security import RateLimiter, client_key

router = APIRouter(prefix="/api")
_login_limiter = RateLimiter(LOGIN_ATTEMPTS_PER_15MIN, window=15 * 60)


class Credentials(BaseModel):
    email: str = Field(..., max_length=254)
    password: str = Field(..., max_length=128)


class Settings(BaseModel):
    history_opt_in: bool | None = None
    language: Literal["en", "hi", "te"] | None = None


class DeleteAccount(BaseModel):
    password: str = Field(..., max_length=128)


def user_dict(u: User) -> dict:
    return {"email": u.email, "role": u.role, "history_opt_in": u.history_opt_in,
            "language": u.language, "created_at": iso(u.created_at)}


def _set_cookie(resp: Response, token: str) -> None:
    resp.set_cookie(COOKIE, token, max_age=SESSION_DAYS * 86400, httponly=True, secure=COOKIE_SECURE,
                    samesite="lax", path="/api")


def _throttle(request: Request, email: str) -> None:
    for key in (f"ip:{client_key(request)}", f"email:{email}"):
        if _login_limiter.hit(key):
            raise HTTPException(429, "Too many attempts. Try again in a few minutes.")


@router.post("/auth/register", status_code=201)
def register(body: Credentials, request: Request, response: Response, db: Session = Depends(get_db)):
    email = validate_email(body.email)
    _throttle(request, email)
    validate_password(body.password)
    if find_user(db, email):
        raise HTTPException(409, "An account with this email already exists.")
    user = User(email=email, password_hash=hash_password(body.password),
                role="admin" if email in ADMIN_EMAILS else "user")
    db.add(user)
    db.commit()
    _set_cookie(response, create_session(db, user))
    return user_dict(user)


@router.post("/auth/login")
def login(body: Credentials, request: Request, response: Response, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    _throttle(request, email)
    user = find_user(db, email)
    ok = verify_password(body.password, user.password_hash if user else _DUMMY_HASH)
    if not (user and ok):
        raise HTTPException(401, "Wrong email or password.")
    _set_cookie(response, create_session(db, user))
    return user_dict(user)


@router.post("/auth/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    end_session(db, request.cookies.get(COOKIE))
    response.delete_cookie(COOKIE, path="/api")
    return {"ok": True}


@router.get("/me")
def me(user: User = Depends(current_user)):
    return user_dict(user)


@router.patch("/me")
def update_me(body: Settings, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if body.history_opt_in is not None:
        user.history_opt_in = body.history_opt_in
    if body.language is not None:
        user.language = body.language
    db.add(user)
    db.commit()
    return user_dict(user)


@router.get("/me/history")
def history(limit: int = 50, offset: int = 0, user: User = Depends(current_user), db: Session = Depends(get_db)):
    limit = max(1, min(limit, 200))
    rows = db.scalars(select(Scan).where(Scan.user_id == user.id, Scan.input_text.is_not(None))
                      .order_by(Scan.created_at.desc()).limit(limit).offset(max(0, offset))).all()
    return {"items": [scan_summary(s) for s in rows], "history_opt_in": user.history_opt_in}


@router.delete("/me/history")
def clear_history(user: User = Depends(current_user), db: Session = Depends(get_db)):
    # keep the anonymous counts for analytics, drop everything that identifies what was scanned
    for s in db.scalars(select(Scan).where(Scan.user_id == user.id)):
        s.input_text, s.result, s.user_id = None, None, None
    db.commit()
    return {"ok": True}


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    s = db.get(Scan, scan_id)
    if s is None or s.user_id != user.id or s.result is None:
        raise HTTPException(404, "Scan not found.")
    return s.result


@router.delete("/me")
def delete_account(body: DeleteAccount, response: Response, user: User = Depends(current_user),
                   db: Session = Depends(get_db)):
    if not verify_password(body.password, user.password_hash):
        raise HTTPException(401, "Wrong password.")
    clear_history(user, db)
    db.execute(delete(AuthSession).where(AuthSession.user_id == user.id))
    db.delete(user)
    db.commit()
    response.delete_cookie(COOKIE, path="/api")
    return {"ok": True}
