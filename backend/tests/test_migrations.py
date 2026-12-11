"""Schema migrations: fresh databases, databases from before migrations, and models in sync."""
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import MetaData, Table, create_engine, inspect

from app.db import Base, init_db


def _engine(tmp_path, name):
    return create_engine(f"sqlite:///{(tmp_path / name).as_posix()}")


def test_fresh_database_gets_every_table(tmp_path):
    eng = _engine(tmp_path, "fresh.db")
    init_db(eng)
    tables = set(inspect(eng).get_table_names())
    assert {"users", "sessions", "scans", "alembic_version"} <= tables
    init_db(eng)  # running again is a no-op


def test_models_match_migrations(tmp_path):
    eng = _engine(tmp_path, "diff.db")
    init_db(eng)
    with eng.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
    assert diff == [], f"models changed without a migration: {diff}"


def test_database_from_before_migrations_is_upgraded(tmp_path):
    eng = _engine(tmp_path, "legacy.db")
    old = MetaData()
    for t in Base.metadata.sorted_tables:  # the old create_all() schema, without scans.ml_prob
        cols = [c.copy() for c in t.columns if not (t.name == "scans" and c.name == "ml_prob")]
        Table(t.name, old, *cols)
    old.create_all(eng)
    with eng.begin() as conn:
        conn.exec_driver_sql("INSERT INTO users (email, password_hash, role, history_opt_in, language, created_at) "
                             "VALUES ('keep@example.com', 'x', 'user', 0, 'en', '2026-01-01')")
    init_db(eng)
    insp = inspect(eng)
    assert "ml_prob" in {c["name"] for c in insp.get_columns("scans")}
    assert "alembic_version" in insp.get_table_names()
    with eng.connect() as conn:
        assert conn.exec_driver_sql("SELECT email FROM users").scalar() == "keep@example.com"
