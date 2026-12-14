"""Phase 4.2 security hardening tests: bindings, headers, cookies, validation, and uploads."""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from triage import PROJECT_ROOT
from triage.config import Settings
from triage.db import session_scope
from triage.web.app import create_app
from triage.web.auth import ensure_user


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'<meta name="csrf-token" content="([^"]*)"', html_text)
    assert m is not None and m.group(1)
    return m.group(1)


def _setup_sec_app(tmp_path: Path, *, cookie_secure: bool = False):
    db_path = tmp_path / "sec.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "src/triage/migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    settings = Settings.model_validate(
        {
            "app": {"cookie_secure": cookie_secure},
            "database": {"sqlite_path": str(db_path)},
            "agent": {"worker_enabled": False},
            "reports": {"output_dir": str(tmp_path / "reports")},
            "secrets": {"session_secret": "security-test-secret-0123456789abcdef"},
        }
    )
    app = create_app(settings=settings)
    with session_scope(app.state.session_factory) as session:
        ensure_user(session, username="analyst", password="analyst-password", role="analyst")
    return app


def test_compose_bindings_config_defaults_and_no_hardcoded_secrets() -> None:
    compose = yaml.safe_load((PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]

    # DB and Ollama must NOT expose ports on host
    assert "ports" not in services["db"]
    assert "ports" not in services["ollama"]

    # App must bind strictly to 127.0.0.1
    app_ports = services["app"]["ports"]
    assert len(app_ports) == 1
    assert str(app_ports[0]).startswith("127.0.0.1:")

    # Config default host must be 127.0.0.1
    cfg = yaml.safe_load((PROJECT_ROOT / "config.example.yaml").read_text(encoding="utf-8"))
    assert cfg["app"]["host"] == "127.0.0.1"
    assert "password" not in cfg.get("secrets", {})


def test_security_headers_autoescape_cookies_and_query_validation(tmp_path: Path) -> None:
    app = _setup_sec_app(tmp_path, cookie_secure=True)
    assert app.state.templates.env.autoescape is True

    client = TestClient(app)
    r_login_page = client.get("/login")
    assert r_login_page.status_code == 200
    assert r_login_page.headers["x-content-type-options"] == "nosniff"
    assert r_login_page.headers["x-frame-options"] == "DENY"
    assert "script-src 'self'" in r_login_page.headers["content-security-policy"]

    # Login sets HttpOnly, SameSite=lax, and Secure cookie when cookie_secure=True
    r_login = client.post(
        "/login",
        data={"username": "analyst", "password": "analyst-password", "next_url": "/alerts"},
        follow_redirects=False,
    )
    assert r_login.status_code == 303
    set_cookie = r_login.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie
    assert "samesite=lax" in set_cookie
    assert "secure" in set_cookie

    # Simulate HTTPS client carrying secure cookie to verify strict query validation (400 not 500)
    https_client = TestClient(app, base_url="https://testserver")
    https_client.post(
        "/login",
        data={"username": "analyst", "password": "analyst-password", "next_url": "/alerts"},
    )
    assert https_client.get("/alerts?client_id=notanint").status_code == 400
    assert https_client.get("/alerts?severity=bogus").status_code == 400
    assert https_client.get("/alerts?sort=drop_table").status_code == 400

    app.state.engine.dispose()


def test_upload_ingest_validation_and_end_to_end_alert(tmp_path: Path) -> None:
    app = _setup_sec_app(tmp_path, cookie_secure=False)
    client = TestClient(app)

    assert client.get("/ingest", follow_redirects=False).status_code == 303

    client.post(
        "/login",
        data={"username": "analyst", "password": "analyst-password", "next_url": "/ingest"},
    )
    r_page = client.get("/ingest")
    assert r_page.status_code == 200
    csrf = _extract_csrf(r_page.text)

    # Missing/bad CSRF rejected
    r_csrf = client.post(
        "/ingest",
        data={
            "client_name": "acme_test",
            "timezone": "UTC",
            "host": "gw-01",
            "source_type": "linux_auth",
            "csrf_token": "wrong",
        },
        files={"logfile": ("auth.log", b"Dec 14 10:00:00 gw-01 sshd[1]: hi\n", "text/plain")},
    )
    assert r_csrf.status_code == 403

    # Path traversal rejected
    r_trav = client.post(
        "/ingest",
        data={
            "client_name": "acme_test",
            "timezone": "UTC",
            "host": "gw-01",
            "source_type": "linux_auth",
            "csrf_token": csrf,
        },
        files={"logfile": ("../../etc/passwd.log", b"line\n", "text/plain")},
    )
    assert r_trav.status_code == 400

    # Disallowed extension rejected
    r_ext = client.post(
        "/ingest",
        data={
            "client_name": "acme_test",
            "timezone": "UTC",
            "host": "gw-01",
            "source_type": "linux_auth",
            "csrf_token": csrf,
        },
        files={"logfile": ("payload.exe", b"MZ", "application/octet-stream")},
    )
    assert r_ext.status_code == 400

    # Invalid timezone rejected
    r_tz = client.post(
        "/ingest",
        data={
            "client_name": "acme_test",
            "timezone": "Mars/Olympus",
            "host": "gw-01",
            "source_type": "linux_auth",
            "csrf_token": csrf,
        },
        files={"logfile": ("auth.log", b"line\n", "text/plain")},
    )
    assert r_tz.status_code == 400

    # Valid upload triggers SSH brute-force rule
    lines = [
        f"Dec 14 10:00:{i:02d} gw-01 sshd[{10 + i}]: Failed password for root "
        f"from 185.220.101.44 port {5000 + i} ssh2"
        for i in range(5)
    ]
    lines.append(
        "Dec 14 10:01:00 gw-01 sshd[99]: Accepted password for backup_svc "
        "from 185.220.101.44 port 5099 ssh2"
    )
    payload = ("\n".join(lines) + "\n").encode("utf-8")

    r_ok = client.post(
        "/ingest",
        data={
            "client_name": "acme_test",
            "timezone": "UTC",
            "host": "gw-01",
            "source_type": "linux_auth",
            "csrf_token": csrf,
        },
        files={"logfile": ("custom_auth.log", payload, "text/plain")},
    )
    assert r_ok.status_code == 200
    assert "Added <strong>6</strong> event(s)" in r_ok.text
    assert "raised <strong>1</strong> new alert(s)" in r_ok.text

    app.state.engine.dispose()
