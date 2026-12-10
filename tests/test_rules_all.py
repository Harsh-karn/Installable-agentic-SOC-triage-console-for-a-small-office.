"""Phase 2.1 tests for all 7 Sigma-style detection rules and full 12-scenario sample coverage."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import select

from triage import PROJECT_ROOT
from triage.db import create_db_engine, create_session_factory, session_scope
from triage.ingest.watcher import ingest_directory
from triage.models import Alert, Case, Client, Event, Source
from triage.rules.engine import evaluate_rules
from triage.rules.loader import load_rules


def _setup_db(db_path: Path):
    db_url = f"sqlite:///{db_path.as_posix()}"
    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "src/triage/migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(database_url=db_url, echo=False)
    return engine, create_session_factory(engine)


def _new_source(session, host: str = "win-01", source_type: str = "windows_json") -> Source:
    client = Client(name="test_co", timezone="UTC")
    session.add(client)
    session.flush()
    src = Source(client_id=client.id, host=host, type=source_type, path=f"/tmp/{host}.log")
    session.add(src)
    session.flush()
    return src


def test_all_seven_rules_load_cleanly() -> None:
    rules = load_rules(PROJECT_ROOT / "rules")
    ids = {r.id for r in rules}
    assert ids == {
        "ssh_bruteforce_then_success",
        "rdp_bruteforce_then_success",
        "new_local_admin",
        "suspicious_powershell",
        "audit_log_cleared",
        "failed_login_spike",
        "unusual_sudo_root",
    }


def test_rdp_and_new_local_admin_and_log_clear_rules(tmp_path: Path) -> None:
    engine, factory = _setup_db(tmp_path / "win_rules.db")
    t0 = datetime(2026, 12, 9, 10, 0, 0, tzinfo=UTC)

    with session_scope(factory) as session:
        src = _new_source(session)
        # 5x failed RDP (LogonType 10) + 1x success (LogonType 10)
        for i in range(5):
            session.add(
                Event(
                    source_id=src.id,
                    line_no=i + 1,
                    ts_utc=t0 + timedelta(seconds=i * 10),
                    host="win-01",
                    event_type="windows_logon_failed",
                    user="fin",
                    src_ip="91.240.118.172",
                    fields={"logon_type": 10},
                    raw_line=f"4625-{i}",
                )
            )
        session.add(
            Event(
                source_id=src.id,
                line_no=6,
                ts_utc=t0 + timedelta(minutes=2),
                host="win-01",
                event_type="windows_logon_success",
                user="fin",
                src_ip="91.240.118.172",
                fields={"logon_type": 10},
                raw_line="4624",
            )
        )
        # Non-privileged group add (Users) should NOT trigger new_local_admin
        session.add(
            Event(
                source_id=src.id,
                line_no=7,
                ts_utc=t0 + timedelta(minutes=3),
                host="win-01",
                event_type="windows_user_created",
                user="bob",
                fields={"target_user": "bob2"},
                raw_line="4720-benign",
            )
        )
        session.add(
            Event(
                source_id=src.id,
                line_no=8,
                ts_utc=t0 + timedelta(minutes=4),
                host="win-01",
                event_type="windows_group_member_added",
                user="bob",
                fields={"group_name": "Users"},
                raw_line="4732-users",
            )
        )
        # Privileged group add (Administrators) SHOULD trigger new_local_admin
        session.add(
            Event(
                source_id=src.id,
                line_no=9,
                ts_utc=t0 + timedelta(minutes=5),
                host="win-01",
                event_type="windows_group_member_added",
                user="bob",
                fields={"group_name": "Administrators"},
                raw_line="4732-admins",
            )
        )
        # Audit log cleared (1102)
        session.add(
            Event(
                source_id=src.id,
                line_no=10,
                ts_utc=t0 + timedelta(minutes=6),
                host="win-01",
                event_type="windows_audit_log_cleared",
                user="bob",
                fields={"event_id": 1102},
                raw_line="1102",
            )
        )
        session.flush()

        res = evaluate_rules(session, PROJECT_ROOT / "rules")
        rule_ids = sorted(session.scalars(select(Alert.rule_id)).all())

    assert res.alerts_created == 3
    assert rule_ids == [
        "audit_log_cleared",
        "new_local_admin",
        "rdp_bruteforce_then_success",
    ]
    engine.dispose()


def test_failed_login_spike_and_unusual_sudo_boundaries(tmp_path: Path) -> None:
    engine, factory = _setup_db(tmp_path / "spike_sudo.db")
    t0 = datetime(2026, 12, 9, 10, 0, 0, tzinfo=UTC)

    with session_scope(factory) as session:
        src = _new_source(session, host="gw-01", source_type="linux_auth")
        # 24 failures -> below spike threshold of 25
        for i in range(24):
            session.add(
                Event(
                    source_id=src.id,
                    line_no=i + 1,
                    ts_utc=t0 + timedelta(seconds=i),
                    host="gw-01",
                    event_type="ssh_login_failed",
                    user="root",
                    src_ip="198.51.100.1",
                    fields={},
                    raw_line=f"fail-24-{i}",
                )
            )
        # 25 failures -> triggers failed_login_spike
        for i in range(25):
            session.add(
                Event(
                    source_id=src.id,
                    line_no=100 + i,
                    ts_utc=t0 + timedelta(minutes=20, seconds=i),
                    host="gw-01",
                    event_type="ssh_login_failed",
                    user="root",
                    src_ip="198.51.100.2",
                    fields={},
                    raw_line=f"fail-25-{i}",
                )
            )
        # it_admin sudo -> allowed
        session.add(
            Event(
                source_id=src.id,
                line_no=200,
                ts_utc=t0 + timedelta(minutes=30),
                host="gw-01",
                event_type="sudo_command",
                user="it_admin",
                cmdline="/usr/bin/apt-get update",
                fields={"target_user": "root"},
                raw_line="sudo-admin",
            )
        )
        # intern sudo -> flagged
        session.add(
            Event(
                source_id=src.id,
                line_no=201,
                ts_utc=t0 + timedelta(minutes=31),
                host="gw-01",
                event_type="sudo_command",
                user="intern",
                cmdline="/bin/bash",
                fields={"target_user": "root"},
                raw_line="sudo-intern",
            )
        )
        session.flush()

        res = evaluate_rules(session, PROJECT_ROOT / "rules")
        alerts = session.scalars(select(Alert).order_by(Alert.rule_id)).all()

    assert res.alerts_created == 2
    assert [(a.rule_id, a.entity) for a in alerts] == [
        ("failed_login_spike", "198.51.100.2"),
        ("unusual_sudo_root", "intern"),
    ]
    engine.dispose()


def test_sample_twelve_scenarios_all_raise_expected_alerts(tmp_path: Path) -> None:
    engine, factory = _setup_db(tmp_path / "full_sample.db")
    labels = json.loads((PROJECT_ROOT / "sample/labels.json").read_text(encoding="utf-8"))
    expected_rules = sorted(s["primary_rule"] for s in labels["scenarios"])

    with session_scope(factory) as session:
        ingest_directory(session, PROJECT_ROOT / "sample", default_year=2026)
        res = evaluate_rules(session, PROJECT_ROOT / "rules")
        alerts = session.scalars(select(Alert)).all()
        cases = session.scalars(select(Case)).all()

    actual_rules = sorted(a.rule_id for a in alerts)
    assert res.rules_loaded == 7
    assert res.alerts_created == 12
    assert len(cases) == 12
    assert actual_rules == expected_rules
    assert all(c.triage_state == "queued" for c in cases)
    engine.dispose()
