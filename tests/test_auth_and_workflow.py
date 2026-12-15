"""Tests for Argon2 auth, sessions, CSRF, rate limiting, and case workflow."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import select

from triage import PROJECT_ROOT
from triage.config import Settings
from triage.db import session_scope
from triage.models import Alert, Case, CaseHistory, Client, Comment
from triage.web.app import create_app
from triage.web.auth import authenticate_user, ensure_user


def _setup_app_and_case(tmp_path: Path):
    db_path = tmp_path / "auth_wf.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "src/triage/migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    settings = Settings.model_validate(
        {
            "database": {"sqlite_path": str(db_path)},
            "agent": {"worker_enabled": False},
            "secrets": {"session_secret": "test-secret-key-for-auth-tests"},
        }
    )
    app = create_app(settings=settings)
    engine = app.state.engine
    factory = app.state.session_factory

    ts = datetime(2026, 12, 11, 10, 0, 0, tzinfo=UTC)
    with session_scope(factory) as session:
        user1 = ensure_user(
            session, username="alice", password="alice-password-123", role="analyst"
        )
        user2 = ensure_user(session, username="bob", password="bob-password-123", role="admin")
        client = Client(name="acme_dental", timezone="America/New_York")
        session.add(client)
        session.flush()
        alert = Alert(
            rule_id="ssh_bruteforce_then_success",
            severity="high",
            fingerprint="fp-auth-test-1",
            entity="185.220.101.44",
            window_start=ts,
            window_end=ts,
            evidence_event_ids=[],
        )
        session.add(alert)
        session.flush()
        case = Case(
            alert_id=alert.id,
            client_id=client.id,
            status="open",
            triage_state="triaged",
            agent_verdict="malicious",
            agent_confidence=0.92,
            agent_summary="Agent flagged malicious SSH brute-force compromise.",
        )
        session.add(case)
        session.flush()
        case_id = case.id
        alice_id = user1.id
        bob_id = user2.id

    return app, engine, factory, case_id, alice_id, bob_id


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'<meta name="csrf-token" content="([^"]*)"', html_text)
    assert m is not None and m.group(1)
    return m.group(1)


def test_argon2_hashing_and_login_rate_limiter(tmp_path: Path) -> None:
    app, engine, factory, _, _, _ = _setup_app_and_case(tmp_path)
    with session_scope(factory) as session:
        assert authenticate_user(session, "alice", "alice-password-123") is not None
        assert authenticate_user(session, "alice", "wrong-password") is None

    client = TestClient(app)
    for _ in range(10):
        resp = client.post(
            "/login",
            data={"username": "alice", "password": "wrong-password", "next_url": "/alerts"},
        )
        assert resp.status_code == 401

    blocked = client.post(
        "/login",
        data={"username": "alice", "password": "alice-password-123", "next_url": "/alerts"},
    )
    assert blocked.status_code == 429

    # Lockout persists across an app restart against the same database
    restarted_app = create_app(settings=app.state.settings)
    restarted_client = TestClient(restarted_app)
    still_blocked = restarted_client.post(
        "/login",
        data={"username": "alice", "password": "alice-password-123", "next_url": "/alerts"},
    )
    assert still_blocked.status_code == 429
    restarted_app.state.engine.dispose()
    engine.dispose()


def test_case_workflow_csrf_and_history_audit_trail(tmp_path: Path) -> None:
    app, engine, factory, case_id, alice_id, bob_id = _setup_app_and_case(tmp_path)
    client = TestClient(app)

    # Login as alice
    r_login = client.post(
        "/login",
        data={"username": "alice", "password": "alice-password-123", "next_url": "/alerts"},
        follow_redirects=False,
    )
    assert r_login.status_code == 303
    assert "soc_session" in client.cookies

    r_alerts = client.get("/alerts")
    assert r_alerts.status_code == 200
    csrf = _extract_csrf(r_alerts.text)

    # CSRF failure rejected (403)
    bad_csrf = client.post(
        f"/cases/{case_id}/comment",
        data={"body": "Should fail", "csrf_token": "wrong-token"},
    )
    assert bad_csrf.status_code == 403

    # 1. Assign to bob
    r_assign = client.post(
        f"/cases/{case_id}/assign",
        data={"assignee_id": str(bob_id), "reason": "Escalating to admin", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert r_assign.status_code == 303

    # 2. Comment
    r_comment = client.post(
        f"/cases/{case_id}/comment",
        data={"body": "Verified external IP in firewall logs.", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert r_comment.status_code == 303

    # 3. Accept agent verdict
    r_accept = client.post(
        f"/cases/{case_id}/accept",
        data={"note": "Confirmed compromise", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert r_accept.status_code == 303

    # 4. Override without reason -> rejected (400) with friendly HTML banner
    r_override_bad = client.post(
        f"/cases/{case_id}/override",
        data={"verdict": "benign", "reason": "   ", "csrf_token": csrf},
    )
    assert r_override_bad.status_code == 400
    assert "Action rejected:" in r_override_bad.text

    # 5. Override with reason -> succeeds
    r_override = client.post(
        f"/cases/{case_id}/override",
        data={
            "verdict": "benign",
            "reason": "Authorized penetration test from partner IP.",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert r_override.status_code == 303

    # 6. Close without valid enum -> rejected; close with valid enum -> succeeds
    r_close_bad = client.post(
        f"/cases/{case_id}/close",
        data={"close_reason": "invalid_enum", "close_note": "done", "csrf_token": csrf},
    )
    assert r_close_bad.status_code == 400

    r_close = client.post(
        f"/cases/{case_id}/close",
        data={
            "close_reason": "benign_positive",
            "close_note": "Verified authorized pentest window.",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert r_close.status_code == 303

    # 7. Retry triage
    r_retry = client.post(
        f"/cases/{case_id}/retry",
        data={"csrf_token": csrf},
        follow_redirects=False,
    )
    assert r_retry.status_code == 303

    # Verify DB state and append-only CaseHistory
    with session_scope(factory) as session:
        case = session.get(Case, case_id)
        assert case is not None
        assert case.assignee_id == bob_id
        assert case.analyst_verdict == "benign"
        assert case.status == "closed"
        assert case.close_reason == "benign_positive"
        assert case.triage_state == "queued"

        comments = session.scalars(select(Comment).where(Comment.case_id == case_id)).all()
        assert len(comments) == 1
        assert comments[0].user_id == alice_id

        history = session.scalars(
            select(CaseHistory).where(CaseHistory.case_id == case_id).order_by(CaseHistory.id.asc())
        ).all()
        actions = [h.action for h in history]
        assert actions == [
            "assign",
            "status_change",
            "comment",
            "verdict_accept",
            "verdict_override",
            "close",
            "triage_retry",
        ]
        assert all(h.user_id == alice_id for h in history)
        override_row = next(h for h in history if h.action == "verdict_override")
        assert override_row.old_value == "malicious"
        assert override_row.new_value == "benign"
        assert "penetration test" in (override_row.reason or "")

    # Logout clears session cookie
    r_logout = client.post("/logout", follow_redirects=False)
    assert r_logout.status_code == 303
    r_after = client.get("/alerts", follow_redirects=False)
    assert r_after.status_code == 303
    assert r_after.headers["location"].startswith("/login")

    engine.dispose()
