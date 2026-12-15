"""Database connection setup and session helpers.

Supports both PostgreSQL (used in Docker) and SQLite (used in tests and local runs).
Also provides a read-only session wrapper so AI agent tools can never write to the DB.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from triage.config import Settings, get_settings


def create_db_engine(database_url: str | None = None, echo: bool | None = None) -> Engine:
    """Create a SQLAlchemy engine with safe defaults for SQLite or PostgreSQL."""
    settings: Settings | None = None
    if database_url is None or echo is None:
        settings = get_settings()
    url = database_url or settings.effective_database_url  # type: ignore[union-attr]
    is_echo = settings.database.echo if echo is None else echo  # type: ignore[union-attr]

    connect_args: dict[str, Any] = {}
    if url.startswith("sqlite"):
        # FastAPI and our background worker share SQLite across threads.
        connect_args["check_same_thread"] = False

    engine = create_engine(url, echo=is_echo, future=True, connect_args=connect_args)

    if url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
            # Turn on foreign-key checks and WAL mode so concurrent reads/writes don't lock up.
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


@contextmanager
def session_scope(factory: sessionmaker[Session]) -> Iterator[Session]:
    """Open a read/write DB transaction and commit on success or roll back on error."""
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


@contextmanager
def readonly_session_scope(engine: Engine) -> Iterator[Session]:
    """Open a database-enforced read-only session so agent tools cannot modify rows."""
    url = str(engine.url)
    with engine.connect() as conn:
        # Lock the connection at the DB driver level, not just in Python code.
        if url.startswith("sqlite"):
            conn.execute(text("PRAGMA query_only = ON"))
        elif url.startswith("postgresql"):
            conn.execute(text("SET TRANSACTION READ ONLY"))
        session = Session(bind=conn, autoflush=False, expire_on_commit=False)
        try:
            yield session
        finally:
            session.close()
            if url.startswith("sqlite"):
                conn.execute(text("PRAGMA query_only = OFF"))
            conn.rollback()
