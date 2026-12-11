"""Database models and session handling (SQLAlchemy 2.x; SQLite in dev, PostgreSQL in Docker).

Privacy by design:
  * raw IP addresses are never stored, only a keyed hash (for guest quotas);
  * a scan's input text and full result are stored ONLY for signed-in users who turned history on;
    everyone else's scans keep just kind, verdict, score and versions (for aggregate analytics);
  * passwords are scrypt hashes, session tokens are stored as SHA-256 hashes.
"""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone

from sqlalchemy import (JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, create_engine,
                        event, inspect, select, text)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from .config import DATABASE_URL


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def aware(d: datetime) -> datetime:
    """SQLite drops tzinfo; every stored time is UTC."""
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def iso(d: datetime) -> str:
    return aware(d).isoformat()


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="user")          # user | admin
    history_opt_in: Mapped[bool] = mapped_column(Boolean, default=False)
    language: Mapped[str] = mapped_column(String(8), default="en")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuthSession(Base):
    __tablename__ = "sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: uuid.uuid4().hex)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=True)
    client_hash: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    kind: Mapped[str] = mapped_column(String(16))
    verdict: Mapped[str] = mapped_column(String(16), index=True)
    risk_score: Mapped[int] = mapped_column(Integer)
    scoring_version: Mapped[str] = mapped_column(String(16))
    model_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    ml_prob: Mapped[float | None] = mapped_column(Float, nullable=True)   # for model drift monitoring
    # only for opted-in users:
    input_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    result: Mapped[dict | None] = mapped_column(JSON, nullable=True)


def _make_engine(url: str):
    kw = {}
    if url.startswith("sqlite"):
        path = url.split("sqlite:///", 1)[-1]
        if path and path != ":memory:":
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        kw["connect_args"] = {"check_same_thread": False}
    eng = create_engine(url, pool_pre_ping=True, **kw)
    if url.startswith("sqlite"):
        @event.listens_for(eng, "connect")
        def _fk_on(conn, _):  # SQLite ignores foreign keys (and cascades) unless asked
            conn.execute("PRAGMA foreign_keys=ON")
    return eng


engine = _make_engine(DATABASE_URL)
SessionLocal = sessionmaker(engine, expire_on_commit=False)


# Columns that existed only as in-place additions before migrations were introduced.
# A database created by that older code is brought to this shape, then stamped as revision 0001.
_LEGACY_COLUMNS = [("scans", "ml_prob", "FLOAT")]
_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def init_db(eng=None) -> None:
    """Apply pending Alembic migrations (backend/migrations). Safe to run at every start."""
    from alembic import command
    from alembic.config import Config

    eng = eng or engine
    cfg = Config(os.path.join(_BACKEND_DIR, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(_BACKEND_DIR, "migrations"))
    cfg.attributes["configure_logger"] = False
    with eng.begin() as conn:
        cfg.attributes["connection"] = conn
        insp = inspect(conn)
        tables = set(insp.get_table_names())
        if "users" in tables and "alembic_version" not in tables:
            for table, col, sqltype in _LEGACY_COLUMNS:
                if col not in {c["name"] for c in insp.get_columns(table)}:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {sqltype}"))
            command.stamp(cfg, "0001")
        command.upgrade(cfg, "head")


def get_db():
    with SessionLocal() as s:
        yield s


__all__ = ["Base", "User", "AuthSession", "Scan", "Session", "select", "engine", "SessionLocal",
           "init_db", "get_db", "utcnow"]
