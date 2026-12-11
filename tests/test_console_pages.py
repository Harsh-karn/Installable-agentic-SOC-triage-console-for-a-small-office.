"""Phase 3.2 tests for queue filters, case detail, evidence viewer, trace page, and XSS escaping."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from triage import PROJECT_ROOT
from triage.config import Settings
from triage.db import session_scope
from triage.models import (
    AgentRun,
    AgentStep,
    Alert,
    Case,
    CaseHistory,
    Client,
    Comment,
    Event,
    Source,
)
from triage.web.app import create_app
from triage.web.auth import ensure_user


def _seed_console_app(tmp_path: Path):
    db_path = tmp_path / "console.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "src/triage/migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    settings = Settings.model_validate(
        {
            "database": {"sqlite_path": str(db_path)},
            "agent": {"worker_enabled": False},
            "secrets": {"session_secret": "console-test-secret"},
        }
    )
    app = create_app(settings=settings)
    factory = app.state.session_factory

    t0 = datetime(2026, 12, 11, 8, 0, 0, tzinfo=UTC)
    with session_scope(factory) as session:
        user = ensure_user(session, username="analyst", password="analyst-password", role="analyst")
        c1 = Client(name="acme_dental", timezone="America/New_York")
        c2 = Client(name="northstar_legal", timezone="America/Chicago")
        session.add_all([c1, c2])
        session.flush()

        src = Source(client_id=c1.id, host="gw-acme-01", type="linux_auth", path="acme/auth.log")
        session.add(src)
        session.flush()

        events = []
        for idx in range(1, 10):
            raw = f"Dec 11 08:00:0{idx} gw-acme-01 sshd[10]: line {idx}"
            if idx == 5:
                raw = "Dec 11 08:00:05 gw-acme-01 sshd[10]: Failed <script>alert(1)</script>"
            ev = Event(
                source_id=src.id,
                line_no=idx,
                ts_utc=t0 + timedelta(seconds=idx),
                host="gw-acme-01",
                event_type="ssh_login_failed" if idx == 5 else "unknown",
                user="root" if idx == 5 else None,
                src_ip="185.220.101.44" if idx == 5 else None,
                fields={},
                raw_line=raw,
            )
            events.append(ev)
        session.add_all(events)
        session.flush()
        target_ev_id = events[4].id  # line_no=5

        a1 = Alert(
            rule_id="ssh_bruteforce_then_success",
            severity="high",
            fingerprint="fp-c1",
            entity="185.220.101.44",
            window_start=t0,
            window_end=t0 + timedelta(minutes=1),
            evidence_event_ids=[target_ev_id],
        )
        a2 = Alert(
            rule_id="audit_log_cleared",
            severity="critical",
            fingerprint="fp-c2",
            entity="j.miller",
            window_start=t0 + timedelta(hours=1),
            window_end=t0 + timedelta(hours=1),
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
            agent_confidence=0.93,
            agent_summary="SSH brute-force compromise.",
            timeline=[
                {"ts": t0.isoformat(), "text": "Brute force observed", "evidence": [target_ev_id]}
            ],
            next_steps=["Block IP"],
        )
        case2 = Case(
            alert_id=a2.id,
            client_id=c2.id,
            status="open",
            triage_state="untriaged",
            agent_verdict="untriaged",
            agent_confidence=0.0,
            agent_summary="Deterministic fallback summary.",
            assignee_id=user.id,
        )
        session.add_all([case1, case2])
        session.flush()

        session.add(Comment(case_id=case1.id, user_id=user.id, body="<script>alert(2)</script>"))
        session.add(
            CaseHistory(
                case_id=case1.id,
                user_id=None,
                action="agent_triaged",
                field="triage_state",
                old_value="running",
                new_value="triaged",
                reason="verdict=malicious",
            )
        )
        run = AgentRun(
            case_id=case1.id,
            model="qwen2.5:3b",
            status="completed",
            duration_ms=412,
            prompt_tokens=200,
            completion_tokens=75,
            tool_calls=1,
        )
        session.add(run)
        session.flush()
        session.add_all(
            [
                AgentStep(run_id=run.id, idx=0, role="system", content="System prompt"),
                AgentStep(
                    run_id=run.id,
                    idx=1,
                    role="tool",
                    tool_name="search_logs",
                    tool_args={"ip": "185.220.101.44"},
                    tool_result={"count": 1, "events": [{"event_id": target_ev_id}]},
                    duration_ms=14,
                ),
            ]
        )
        session.flush()
        ids = {"case1": case1.id, "case2": case2.id, "ev": target_ev_id, "c1": c1.id}

    return app, ids


def test_queue_filters_case_detail_evidence_drawer_and_trace(tmp_path: Path) -> None:
    app, ids = _seed_console_app(tmp_path)
    client = TestClient(app)

    # Unauthenticated evidence/trace/case redirects to /login
    assert client.get(f"/cases/{ids['case1']}", follow_redirects=False).status_code == 303
    assert client.get(f"/cases/{ids['case1']}/trace", follow_redirects=False).status_code == 303
    assert client.get(f"/evidence/{ids['ev']}", follow_redirects=False).status_code == 303

    r_login = client.post(
        "/login",
        data={"username": "analyst", "password": "analyst-password", "next_url": "/alerts"},
        follow_redirects=False,
    )
    assert r_login.status_code == 303

    # Queue shows both cases sorted by severity (critical case2 before high case1)
    r_q = client.get("/alerts")
    assert r_q.status_code == 200
    assert r_q.text.index(f"/cases/{ids['case2']}") < r_q.text.index(f"/cases/{ids['case1']}")

    # Filter by triage_state=untriaged shows only case2
    r_filt = client.get("/alerts?triage_state=untriaged")
    assert r_filt.status_code == 200
    assert f"/cases/{ids['case2']}" in r_filt.text
    assert f"/cases/{ids['case1']}" not in r_filt.text

    # Filter yielding empty state offers reset
    r_none = client.get("/alerts?severity=low")
    assert r_none.status_code == 200
    assert "Reset filters" in r_none.text

    # Case 1 detail page (triaged + escaped comment XSS + evidence chip + history)
    r_c1 = client.get(f"/cases/{ids['case1']}")
    assert r_c1.status_code == 200
    assert "SSH brute-force compromise." in r_c1.text
    assert f"openEvidenceDrawer({ids['ev']})" in r_c1.text
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in r_c1.text
    assert "<script>alert(2)</script>" not in r_c1.text
    assert "agent_triaged" in r_c1.text

    # Case 2 detail page (untriaged fallback banner + Retry Triage)
    r_c2 = client.get(f"/cases/{ids['case2']}")
    assert r_c2.status_code == 200
    assert "Untriaged (Fallback Active)" in r_c2.text
    assert "Retry Triage" in r_c2.text

    # Evidence drawer partial returns +/-5 context lines, highlighted target, escaped XSS
    r_ev = client.get(f"/evidence/{ids['ev']}", headers={"X-Requested-With": "fetch"})
    assert r_ev.status_code == 200
    assert "highlighted" in r_ev.text
    assert "line 1" in r_ev.text
    assert "line 9" in r_ev.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in r_ev.text
    assert "<script>alert(1)</script>" not in r_ev.text

    # Full evidence page works too
    r_ev_full = client.get(f"/evidence/{ids['ev']}")
    assert r_ev_full.status_code == 200
    assert "<html" in r_ev_full.text.lower()

    # Trace page renders model, tokens, duration, tool step, and evidence chip
    r_tr = client.get(f"/cases/{ids['case1']}/trace")
    assert r_tr.status_code == 200
    assert "qwen2.5:3b" in r_tr.text
    assert "412 ms" in r_tr.text
    assert "200 / 75" in r_tr.text
    assert "search_logs" in r_tr.text
    assert re.search(rf"openEvidenceDrawer\({ids['ev']}\)", r_tr.text)

    app.state.engine.dispose()
