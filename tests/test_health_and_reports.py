"""Phase 3.3 tests for the Health page, Daily Client Report, print CSS, and CLI export."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from triage import PROJECT_ROOT
from triage.cases import override_verdict
from triage.config import Settings
from triage.db import session_scope
from triage.health import collect_health_status
from triage.models import AgentRun, Alert, Case, Client, Event, Source
from triage.reports.daily import build_daily_report, render_standalone_report_html
from triage.web.app import create_app
from triage.web.auth import ensure_user


def _setup_health_report_app(tmp_path: Path):
    db_path = tmp_path / "hr.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "src/triage/migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    settings = Settings.model_validate(
        {
            "database": {"sqlite_path": str(db_path)},
            "agent": {"worker_enabled": False},
            "llm": {"base_url": "http://127.0.0.1:19999/v1", "model": "qwen2.5:3b"},
            "secrets": {"session_secret": "health-report-secret"},
        }
    )
    app = create_app(settings=settings)
    factory = app.state.session_factory

    ts_day = datetime(2026, 12, 2, 15, 0, 0, tzinfo=UTC)
    with session_scope(factory) as session:
        user = ensure_user(session, username="analyst", password="analyst-password", role="analyst")
        c1 = Client(name="acme_dental", timezone="America/New_York")
        session.add(c1)
        session.flush()

        src = Source(
            client_id=c1.id,
            host="gw-acme-01",
            type="linux_auth",
            path="acme_dental/auth.log",
            lines_ok=120,
            lines_failed=2,
            byte_offset=4096,
            last_event_at=ts_day,
        )
        session.add(src)
        session.flush()

        ev = Event(
            source_id=src.id,
            line_no=1,
            ts_utc=ts_day,
            host="gw-acme-01",
            event_type="ssh_login_success",
            user="backup_svc",
            src_ip="185.220.101.44",
            fields={},
            raw_line="Accepted password",
        )
        session.add(ev)
        session.flush()

        a1 = Alert(
            rule_id="ssh_bruteforce_then_success",
            severity="high",
            fingerprint="fp-hr-1",
            entity="185.220.101.44",
            window_start=ts_day,
            window_end=ts_day,
            evidence_event_ids=[ev.id],
        )
        a2 = Alert(
            rule_id="audit_log_cleared",
            severity="critical",
            fingerprint="fp-hr-2",
            entity="j.miller",
            window_start=ts_day,
            window_end=ts_day,
            evidence_event_ids=[],
        )
        session.add_all([a1, a2])
        session.flush()

        case1 = Case(
            alert_id=a1.id,
            client_id=c1.id,
            status="open",
            triage_state="triaged",
            agent_verdict="malicious",
            agent_confidence=0.9,
            agent_summary="SSH compromise.",
        )
        case2 = Case(
            alert_id=a2.id,
            client_id=c1.id,
            status="open",
            triage_state="untriaged",
            agent_verdict="untriaged",
            agent_confidence=0.0,
            agent_summary="Deterministic fallback summary.",
        )
        session.add_all([case1, case2])
        session.flush()

        override_verdict(
            session,
            case_id=case1.id,
            actor=user,
            verdict="benign",
            reason="Authorized test <script>x</script>",
        )

        session.add(
            AgentRun(
                case_id=case1.id,
                model="qwen2.5:3b",
                status="completed",
                duration_ms=250,
                tool_calls=2,
            )
        )
        session.flush()
        client_id = c1.id

    return app, settings, factory, client_id


def test_health_collector_and_web_page(tmp_path: Path) -> None:
    app, settings, factory, _ = _setup_health_report_app(tmp_path)

    with session_scope(factory) as session:
        probe = {
            "reachable": True,
            "configured_model": "qwen2.5:3b",
            "available_models": ["qwen2.5:3b"],
            "model_loaded": True,
            "latency_ms": 18,
            "error": None,
        }
        health = collect_health_status(session, settings, llm_probe=probe)
        assert health.db_ok is True
        assert health.counts["events"] == 1
        assert health.queue_depth["triaged"] == 1
        assert health.queue_depth["untriaged"] == 1
        assert len(health.sources) == 1
        assert health.sources[0].lines_ok == 120
        assert health.sources[0].lines_failed == 2

    client = TestClient(app)
    assert client.get("/health", follow_redirects=False).status_code == 303

    client.post(
        "/login",
        data={"username": "analyst", "password": "analyst-password", "next_url": "/health"},
    )
    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert "System &amp; Pipeline Health" in r_health.text
    assert "acme_dental/auth.log" in r_health.text
    assert "Offline / Unreachable" in r_health.text
    assert "1 triaged" in r_health.text
    app.state.engine.dispose()


def test_daily_report_web_print_css_and_standalone_html(tmp_path: Path) -> None:
    app, _, factory, client_id = _setup_health_report_app(tmp_path)
    client = TestClient(app)

    assert client.get("/reports/daily", follow_redirects=False).status_code == 303

    client.post(
        "/login",
        data={"username": "analyst", "password": "analyst-password", "next_url": "/reports/daily"},
    )
    r_rep = client.get(f"/reports/daily?client_id={client_id}&report_date=2026-12-02")
    assert r_rep.status_code == 200
    assert "@media print" in r_rep.text
    assert "Daily SOC Report" in r_rep.text
    assert "185.220.101.44" in r_rep.text
    assert "gw-acme-01" in r_rep.text
    assert "audit_log_cleared" in r_rep.text
    assert "&lt;script&gt;x&lt;/script&gt;" in r_rep.text
    assert "<script>x</script>" not in r_rep.text

    r_dl = client.get(f"/reports/daily?client_id={client_id}&report_date=2026-12-02&download=1")
    assert r_dl.status_code == 200
    assert "attachment;" in r_dl.headers["content-disposition"]
    assert "Daily SOC Triage Report" in r_dl.text

    # Direct standalone builder check
    with session_scope(factory) as session:
        c = session.get(Client, client_id)
        assert c is not None
        data = build_daily_report(session, client=c, report_date=datetime(2026, 12, 2).date())
        standalone = render_standalone_report_html(data)
        assert data.total_alerts == 2
        assert data.alerts_by_severity["critical"] == 1
        assert data.alerts_by_severity["high"] == 1
        assert len(data.overrides) == 1
        assert "185.220.101.44" in standalone

    app.state.engine.dispose()
