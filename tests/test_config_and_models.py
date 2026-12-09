"""Phase 1.1 tests for configuration loading, Alembic migrations, and SQLAlchemy models."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy.exc import IntegrityError, OperationalError

from triage import PROJECT_ROOT
from triage.config import load_config
from triage.db import (
    create_db_engine,
    create_session_factory,
    readonly_session_scope,
    session_scope,
)
from triage.models import (
    AgentRun,
    AgentStep,
    Alert,
    Case,
    CaseHistory,
    Client,
    Event,
    IpReputation,
    Source,
    User,
)


def _run_migrations(db_path: Path) -> str:
    db_url = f"sqlite:///{db_path.as_posix()}"
    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "src/triage/migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    return db_url


def test_load_config_from_yaml_and_dotenv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        "app:\n  port: 8080\ndatabase:\n  sqlite_path: custom.db\n",
        encoding="utf-8",
    )
    env_file = tmp_path / ".env"
    env_file.write_text(
        "SESSION_SECRET=super-secret-value\nADMIN_PASSWORD=admin-pass\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("SESSION_SECRET", raising=False)
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)

    settings = load_config(config_path=cfg_file, dotenv_path=env_file)
    assert settings.app.port == 8080
    assert settings.secrets.session_secret.get_secret_value() == "super-secret-value"
    assert settings.secrets.admin_password is not None
    assert settings.secrets.admin_password.get_secret_value() == "admin-pass"
    assert settings.effective_database_url.startswith("sqlite:///")
    assert settings.effective_database_url.endswith("custom.db")


def test_migrations_and_model_constraints(tmp_path: Path) -> None:
    db_url = _run_migrations(tmp_path / "test.db")
    engine = create_db_engine(database_url=db_url, echo=False)
    factory = create_session_factory(engine)

    ts = datetime(2026, 12, 9, 10, 15, 30, tzinfo=UTC)

    with session_scope(factory) as session:
        client = Client(name="acme_dental", timezone="America/New_York")
        session.add(client)
        session.flush()

        source = Source(
            client_id=client.id,
            host="gw-acme-01",
            type="linux_auth",
            path="/sample/acme/auth.log",
        )
        session.add(source)
        session.flush()

        ev = Event(
            source_id=source.id,
            line_no=1,
            ts_utc=ts,
            host="gw-acme-01",
            event_type="ssh_login_failed",
            user="root",
            src_ip="203.0.113.45",
            process="sshd",
            pid=1234,
            fields={"method": "password"},
            raw_line="Dec  9 10:15:30 gw-acme-01 sshd[1234]: Failed password for root",
        )
        session.add(ev)
        session.flush()

        alert = Alert(
            rule_id="ssh_bruteforce_then_success",
            severity="high",
            fingerprint="ssh_bf:acme_dental:203.0.113.45:1",
            entity="203.0.113.45",
            window_start=ts,
            window_end=ts,
            evidence_event_ids=[ev.id],
        )
        session.add(alert)
        session.flush()

        user = User(username="analyst1", password_hash="hashed", role="analyst")
        session.add(user)
        session.flush()

        case = Case(alert_id=alert.id, client_id=client.id, assignee_id=user.id)
        session.add(case)
        session.flush()

        session.add(
            CaseHistory(
                case_id=case.id,
                user_id=user.id,
                action="assign",
                field="assignee_id",
                old_value=None,
                new_value=str(user.id),
            )
        )
        run = AgentRun(case_id=case.id, model="qwen2.5:3b", status="completed", tool_calls=1)
        session.add(run)
        session.flush()

        session.add(
            AgentStep(
                run_id=run.id,
                idx=0,
                role="tool",
                tool_name="search_logs",
                tool_args={"ip": "203.0.113.45"},
                tool_result={"event_ids": [ev.id]},
                duration_ms=12,
            )
        )
        session.add(
            IpReputation(
                ip_or_cidr="203.0.113.45",
                category="scanner",
                source="local_ti",
                note="Synthetic bad IP",
            )
        )

    # Verify UTCDateTime returns aware UTC datetime
    with session_scope(factory) as session:
        loaded_ev = session.query(Event).one()
        assert loaded_ev.ts_utc.tzinfo == UTC
        assert loaded_ev.ts_utc == ts

    # Verify idempotency unique constraint on (source_id, line_no)
    with pytest.raises(IntegrityError), session_scope(factory) as session:
        src = session.query(Source).one()
        session.add(
            Event(
                source_id=src.id,
                line_no=1,
                ts_utc=ts,
                host="gw-acme-01",
                event_type="unknown",
                fields={},
                raw_line="duplicate",
            )
        )

    # Verify read-only session blocks writes
    with pytest.raises(OperationalError), readonly_session_scope(engine) as ro_session:
        ro_session.add(Client(name="should_fail", timezone="UTC"))
        ro_session.flush()

    engine.dispose()
