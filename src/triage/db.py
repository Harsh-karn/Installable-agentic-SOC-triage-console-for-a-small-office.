"""SQLAlchemy 2 database engine, session management, and read-only session helper."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from triage.config import Settings, get_settings


def create_db_engine(database_url: str | None = None, echo: bool | None = None) -> Engine:
    settings: Settings | None = None
    if database_url is None or echo is None:
        settings = get_settings()
    url = database_url or settings.effective_database_url  # type: ignore[union-attr]
    is_echo = settings.database.echo if echo is None else echo  # type: ignore[union-attr]

    connect_args: dict[str, Any] = {}
    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False

    engine = create_engine(url, echo=is_echo, future=True, connect_args=connect_args)

    if url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


@contextmanager
def session_scope(factory: sessionmaker[Session]) -> Iterator[Session]:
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
    """Provide a strictly read-only SQLAlchemy session for agent tool queries."""
    url = str(engine.url)
    with engine.connect() as conn:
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
