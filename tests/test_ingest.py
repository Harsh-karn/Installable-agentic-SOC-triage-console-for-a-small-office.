"""Phase 1.3 tests for Linux/Windows parsers, year rollover, timezone handling, and idempotency."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import func, select

from triage import PROJECT_ROOT
from triage.db import create_db_engine, create_session_factory, session_scope
from triage.ingest.linux import SyslogYearTracker, parse_linux_line
from triage.ingest.watcher import ingest_directory, ingest_file
from triage.ingest.windows import parse_windows_line
from triage.models import Client, Event, IpReputation, Source


def _setup_db(db_path: Path):
    db_url = f"sqlite:///{db_path.as_posix()}"
    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "src/triage/migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(database_url=db_url, echo=False)
    return engine, create_session_factory(engine)


def test_linux_parser_year_rollover_and_timezone() -> None:
    tracker = SyslogYearTracker(default_year=2026)
    dec_line = (
        "Dec 31 23:30:00 gw-acme-01 sshd[101]: "
        "Failed password for invalid user admin from 185.220.101.44 port 41000 ssh2"
    )
    jan_line = (
        "Jan  1 00:15:00 gw-acme-01 sshd[102]: "
        "Accepted password for backup_svc from 185.220.101.44 port 41001 ssh2"
    )

    ev1 = parse_linux_line(dec_line, timezone_name="America/New_York", year_tracker=tracker)
    ev2 = parse_linux_line(jan_line, timezone_name="America/New_York", year_tracker=tracker)

    assert ev1.parse_ok is True
    assert ev1.event_type == "ssh_login_failed"
    assert ev1.user == "admin"
    assert ev1.src_ip == "185.220.101.44"
    # 23:30 EST (UTC-5) == 04:30 UTC on 2027-01-01
    assert ev1.ts_utc == datetime(2027, 1, 1, 4, 30, 0, tzinfo=UTC)

    assert ev2.parse_ok is True
    assert ev2.event_type == "ssh_login_success"
    assert ev2.ts_utc == datetime(2027, 1, 1, 5, 15, 0, tzinfo=UTC)


def test_linux_parser_sudo_cron_unknown_and_malformed() -> None:
    sudo_line = (
        "Dec  5 01:40:00 gw-ns-01 sudo:  intern : TTY=pts/2 ; "
        "PWD=/tmp ; USER=root ; COMMAND=/bin/bash -i"
    )
    ev_sudo = parse_linux_line(sudo_line, timezone_name="America/Chicago", default_year=2026)
    assert ev_sudo.event_type == "sudo_command"
    assert ev_sudo.user == "intern"
    assert ev_sudo.cmdline == "/bin/bash -i"
    assert ev_sudo.fields["target_user"] == "root"

    cron_line = "Dec  5 02:00:00 gw-ns-01 CRON[422]: (root) CMD (/usr/local/bin/health.sh)"
    ev_cron = parse_linux_line(cron_line, default_year=2026)
    assert ev_cron.event_type == "cron_exec"

    other_line = "Dec  5 02:01:00 gw-ns-01 kernel: [12.3] TCP link up"
    ev_other = parse_linux_line(other_line, default_year=2026)
    assert ev_other.parse_ok is True
    assert ev_other.event_type == "unknown"

    bad_line = "not a valid syslog line at all"
    ev_bad = parse_linux_line(bad_line, default_host="gw-ns-01")
    assert ev_bad.parse_ok is False
    assert ev_bad.event_type == "unknown"
    assert ev_bad.raw_line == bad_line


def test_windows_parser_flat_nested_xml_and_malformed() -> None:
    flat = json.dumps(
        {
            "EventID": 4688,
            "TimeCreated": "2026-12-05T15:40:00.123Z",
            "Computer": "WS-RCPT-02",
            "SubjectUserName": "l.gomez",
            "NewProcessId": "0x1704",
            "ProcessId": "0x1018",
            "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "ParentProcessName": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
            "CommandLine": "powershell.exe -EncodedCommand SQBFAFgA",
        }
    )
    ev_flat = parse_windows_line(flat)
    assert ev_flat.parse_ok is True
    assert ev_flat.event_type == "windows_process_create"
    assert ev_flat.pid == 0x1704
    assert ev_flat.ppid == 0x1018
    assert ev_flat.fields["parent_process"].endswith("WINWORD.EXE")

    nested = json.dumps(
        {
            "Event": {
                "System": {
                    "EventID": {"#text": 4732},
                    "TimeCreated": {"SystemTime": "2026-12-05T09:12:22.000Z"},
                    "Computer": "DC-NS-01",
                },
                "EventData": {
                    "Data": [
                        {"@Name": "SubjectUserName", "#text": "j.miller"},
                        {"@Name": "TargetUserName", "#text": "Administrators"},
                        {"@Name": "MemberName", "#text": "CN=svc_help"},
                    ]
                },
            }
        }
    )
    ev_nested = parse_windows_line(nested)
    assert ev_nested.parse_ok is True
    assert ev_nested.event_type == "windows_group_member_added"
    assert ev_nested.user == "j.miller"
    assert ev_nested.fields["group_name"] == "Administrators"

    xml_ev = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System><EventID>1102</EventID>"
        '<TimeCreated SystemTime="2026-12-05T09:18:00.000Z"/>'
        "<Computer>DC-NS-01</Computer></System>"
        '<EventData><Data Name="SubjectUserName">j.miller</Data></EventData>'
        "</Event>"
    )
    ev_xml = parse_windows_line(xml_ev)
    assert ev_xml.parse_ok is True
    assert ev_xml.event_type == "windows_audit_log_cleared"
    assert ev_xml.host == "DC-NS-01"
    assert ev_xml.user == "j.miller"

    ev_bad = parse_windows_line("{broken json")
    assert ev_bad.parse_ok is False
    assert ev_bad.event_type == "unknown"


def test_idempotent_sample_ingestion_and_incremental_append(tmp_path: Path) -> None:
    engine, factory = _setup_db(tmp_path / "ingest.db")
    sample_dir = PROJECT_ROOT / "sample"

    # First run: ingest entire sample dataset (~20k events)
    with session_scope(factory) as session:
        summary1 = ingest_directory(session, sample_dir, default_year=2026)

    assert summary1.clients_processed == 2
    assert summary1.sources_processed == 6
    assert summary1.events_added == 20059
    assert summary1.lines_failed == 0
    assert summary1.ip_reputation_loaded == 7

    # Second run: completely idempotent (zero new events)
    with session_scope(factory) as session:
        summary2 = ingest_directory(session, sample_dir, default_year=2026)

    assert summary2.events_added == 0

    with session_scope(factory) as session:
        total_events = session.scalar(select(func.count(Event.id)))
        total_ips = session.scalar(select(func.count(IpReputation.id)))
        assert total_events == 20059
        assert total_ips == 7

    # Incremental append on a standalone log file
    log_file = tmp_path / "live_auth.log"
    log_file.write_text(
        "Dec  9 10:00:00 gw-test sshd[10]: Failed password for root from 1.2.3.4 port 2222 ssh2\n",
        encoding="utf-8",
    )

    with session_scope(factory) as session:
        c = Client(name="live_client", timezone="UTC")
        session.add(c)
        session.flush()
        src = Source(client_id=c.id, host="gw-test", type="linux_auth", path=str(log_file))
        session.add(src)
        session.flush()
        res1 = ingest_file(session, src, default_year=2026)
        assert res1.lines_added == 1
        assert res1.lines_ok == 1
        assert res1.lines_failed == 0

    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(
            "Dec  9 10:01:00 gw-test sshd[11]: "
            "Accepted password for admin from 1.2.3.4 port 2223 ssh2\n"
        )
        fh.write("GARBAGE CORRUPT LINE\n")

    with session_scope(factory) as session:
        src = session.scalar(select(Source).where(Source.path == str(log_file)))
        assert src is not None
        res2 = ingest_file(session, src, default_year=2026)
        assert res2.lines_added == 2
        assert res2.lines_ok == 1
        assert res2.lines_failed == 1

        lines = session.scalars(
            select(Event.line_no).where(Event.source_id == src.id).order_by(Event.line_no)
        ).all()
        assert lines == [1, 2, 3]

    engine.dispose()
