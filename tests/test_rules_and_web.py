"""Phase 1.4 tests for rule engine boundary conditions, sample E2E, and bare /alerts web slice."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from triage import PROJECT_ROOT
from triage.config import Settings
from triage.db import create_db_engine, create_session_factory, session_scope
from triage.ingest.watcher import ingest_directory
from triage.models import Alert, Case, Client, Event, Source
from triage.rules.engine import evaluate_rules
from triage.web.app import create_app
from triage.web.auth import ensure_user


def _setup_db(db_path: Path):
    db_url = f"sqlite:///{db_path.as_posix()}"
    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "src/triage/migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(database_url=db_url, echo=False)
    return db_url, engine, create_session_factory(engine)


def _seed_ssh_events(
    session,
    *,
    src_ip: str,
    fail_count: int,
    include_success: bool,
    success_delay_seconds: int = 120,
) -> None:
    client = Client(name="test_client", timezone="UTC")
    session.add(client)
    session.flush()
    src = Source(client_id=client.id, host="gw-test", type="linux_auth", path="/tmp/auth.log")
    session.add(src)
    session.flush()

    t0 = datetime(2026, 12, 9, 10, 0, 0, tzinfo=UTC)
    for i in range(fail_count):
        session.add(
            Event(
                source_id=src.id,
                line_no=i + 1,
                ts_utc=t0 + timedelta(seconds=i * 10),
                host="gw-test",
                event_type="ssh_login_failed",
                user="root",
                src_ip=src_ip,
                process="sshd",
                fields={},
                raw_line=f"fail {i}",
            )
        )
    if include_success:
        session.add(
            Event(
                source_id=src.id,
                line_no=fail_count + 1,
                ts_utc=t0 + timedelta(seconds=(fail_count - 1) * 10 + success_delay_seconds),
                host="gw-test",
                event_type="ssh_login_success",
                user="backup_svc",
                src_ip=src_ip,
                process="sshd",
                fields={},
                raw_line="success",
            )
        )
    session.flush()


def test_ssh_rule_boundary_below_threshold_no_alert(tmp_path: Path) -> None:
    _, engine, factory = _setup_db(tmp_path / "below.db")
    rules_dir = PROJECT_ROOT / "rules"
    with session_scope(factory) as session:
        _seed_ssh_events(session, src_ip="198.51.100.10", fail_count=4, include_success=True)
        res = evaluate_rules(session, rules_dir)
    assert res.alerts_created == 0
    engine.dispose()


def test_ssh_rule_boundary_exact_threshold_and_dedup(tmp_path: Path) -> None:
    _, engine, factory = _setup_db(tmp_path / "exact.db")
    rules_dir = PROJECT_ROOT / "rules"
    with session_scope(factory) as session:
        _seed_ssh_events(session, src_ip="198.51.100.20", fail_count=5, include_success=True)
        res1 = evaluate_rules(session, rules_dir)
        res2 = evaluate_rules(session, rules_dir)
        alert = session.scalar(select(Alert))
        case = session.scalar(select(Case))

    assert res1.alerts_created == 1
    assert res1.cases_created == 1
    assert res2.alerts_created == 0
    assert alert is not None
    assert len(alert.evidence_event_ids) == 6
    assert case is not None
    assert case.status == "open"
    assert case.triage_state == "queued"
    engine.dispose()


def test_ssh_rule_outside_followup_window_no_alert(tmp_path: Path) -> None:
    _, engine, factory = _setup_db(tmp_path / "late.db")
    rules_dir = PROJECT_ROOT / "rules"
    with session_scope(factory) as session:
        _seed_ssh_events(
            session,
            src_ip="198.51.100.30",
            fail_count=5,
            include_success=True,
            success_delay_seconds=1200,
        )
        res = evaluate_rules(session, rules_dir)
    assert res.alerts_created == 0
    engine.dispose()


def test_sample_e2e_ingest_rules_and_web_alerts(tmp_path: Path) -> None:
    db_path = tmp_path / "e2e.db"
    db_url, engine, factory = _setup_db(db_path)

    # Unauthenticated /alerts redirects to /login; /api/healthz stays reachable
    settings = Settings.model_validate(
        {
            "database": {"sqlite_path": str(db_path)},
            "agent": {"worker_enabled": False},
        }
    )
    app = create_app(settings=settings)
    client = TestClient(app)

    r_anon = client.get("/alerts", follow_redirects=False)
    assert r_anon.status_code == 303
    assert r_anon.headers["location"].startswith("/login")

    with session_scope(factory) as session:
        ensure_user(session, username="analyst1", password="secret-password", role="analyst")

    r_login = client.post(
        "/login",
        data={"username": "analyst1", "password": "secret-password", "next_url": "/alerts"},
        follow_redirects=False,
    )
    assert r_login.status_code == 303

    r_empty = client.get("/alerts")
    assert r_empty.status_code == 200
    assert "No alerts found yet" in r_empty.text

    # Ingest sample and evaluate Day 1 SSH rule
    with session_scope(factory) as session:
        ingest_summary = ingest_directory(session, PROJECT_ROOT / "sample", default_year=2026)
        rule_summary = evaluate_rules(session, PROJECT_ROOT / "rules")
        entities = set(session.scalars(select(Alert.entity)).all())
        case_count = session.scalar(select(func.count(Case.id)))

    assert ingest_summary.events_added == 20059
    assert rule_summary.alerts_created == 12
    assert case_count == 12
    assert {"185.220.101.44", "45.155.205.91", "10.10.20.45"}.issubset(entities)

    # Re-run ingest + rules -> zero new alerts
    with session_scope(factory) as session:
        ingest_2 = ingest_directory(session, PROJECT_ROOT / "sample", default_year=2026)
        rule_2 = evaluate_rules(session, PROJECT_ROOT / "rules")
    assert ingest_2.events_added == 0
    assert rule_2.alerts_created == 0

    r_list = client.get("/alerts")
    assert r_list.status_code == 200
    assert "ssh_bruteforce_then_success" in r_list.text
    assert "185.220.101.44" in r_list.text
    assert "45.155.205.91" in r_list.text

    r_healthz = client.get("/api/healthz")
    assert r_healthz.status_code == 200
    assert r_healthz.json() == {"status": "ok"}

    app.state.engine.dispose()
    engine.dispose()
