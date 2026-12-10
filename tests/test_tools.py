"""Phase 2.2 tests for the 4 read-only agent tools, parameter validation, and size caps."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import select

from triage import PROJECT_ROOT
from triage.agent.tools import TOOL_DEFINITIONS, execute_tool
from triage.config import AgentConfig
from triage.db import create_db_engine, create_session_factory, session_scope
from triage.ingest.watcher import ingest_directory
from triage.models import Event
from triage.rules.engine import evaluate_rules


def _setup_sample_db(db_path: Path):
    db_url = f"sqlite:///{db_path.as_posix()}"
    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "src/triage/migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(database_url=db_url, echo=False)
    factory = create_session_factory(engine)
    with session_scope(factory) as session:
        ingest_directory(session, PROJECT_ROOT / "sample", default_year=2026)
        evaluate_rules(session, PROJECT_ROOT / "rules")
    return engine, factory


def test_tool_definitions_match_four_tools() -> None:
    names = [t["function"]["name"] for t in TOOL_DEFINITIONS]
    assert names == ["search_logs", "ip_reputation", "process_tree", "past_cases"]


def test_search_logs_validation_and_caps(tmp_path: Path) -> None:
    engine, _ = _setup_sample_db(tmp_path / "tools.db")

    # Missing filter -> ValidationError
    bad = execute_tool(engine, "search_logs", {})
    assert bad.error is not None

    # Extra unknown field -> forbidden
    extra = execute_tool(engine, "search_logs", {"ip": "185.220.101.44", "drop_table": True})
    assert extra.error is not None

    # Valid query capped by max_search_results
    cfg = AgentConfig(max_search_results=5, max_tool_output_chars=12000)
    res = execute_tool(engine, "search_logs", {"ip": "185.220.101.44", "limit": 20}, agent_cfg=cfg)
    assert res.error is None
    assert res.output["count"] == 5
    assert res.output["truncated"] is True
    assert len(res.returned_event_ids) == 5
    assert all("event_id" in ev and "local_time" in ev for ev in res.output["events"])

    # Character cap shrinks returned events and returned_event_ids matches surviving items
    tiny_cfg = AgentConfig(max_search_results=20, max_tool_output_chars=1000)
    tiny_res = execute_tool(
        engine, "search_logs", {"ip": "185.220.101.44", "limit": 20}, agent_cfg=tiny_cfg
    )
    assert tiny_res.error is None
    assert tiny_res.output["truncated"] is True
    assert len(tiny_res.returned_event_ids) == tiny_res.output["count"]
    assert tiny_res.output["count"] < 20

    engine.dispose()


def test_ip_reputation_private_and_known_bad(tmp_path: Path) -> None:
    engine, _ = _setup_sample_db(tmp_path / "iprep.db")

    bad_arg = execute_tool(engine, "ip_reputation", {"ip": "not-an-ip"})
    assert bad_arg.error is not None

    priv = execute_tool(engine, "ip_reputation", {"ip": "10.10.20.45"})
    assert priv.error is None
    assert priv.output["is_private"] is True
    assert priv.output["known_malicious"] is False

    mal = execute_tool(engine, "ip_reputation", {"ip": "185.220.101.44"})
    assert mal.error is None
    assert mal.output["is_private"] is False
    assert mal.output["known_malicious"] is True
    assert mal.output["matches"][0]["category"] == "c2_and_bruteforce"

    engine.dispose()


def test_process_tree_and_past_cases(tmp_path: Path) -> None:
    engine, factory = _setup_sample_db(tmp_path / "ptree.db")

    # Find S05 powershell event PID on WS-RCPT-02
    with session_scope(factory) as session:
        ps_ev = session.scalar(
            select(Event).where(
                Event.host == "WS-RCPT-02",
                Event.event_type == "windows_process_create",
                Event.pid == 0x1704,
            )
        )
        assert ps_ev is not None
        ts_iso = ps_ev.ts_utc.isoformat()

    pt = execute_tool(
        engine,
        "process_tree",
        {"host": "WS-RCPT-02", "pid": 0x1704, "ts": ts_iso, "window_minutes": 10},
    )
    assert pt.error is None
    assert pt.output["count"] >= 2  # powershell.exe + child cmd.exe
    procs = [e["process"] for e in pt.output["events"]]
    assert any("powershell.exe" in (p or "").lower() for p in procs)
    assert any("cmd.exe" in (p or "").lower() for p in procs)
    assert len(pt.returned_event_ids) == pt.output["count"]

    # Linux host gives honest limitation note
    linux_pt = execute_tool(
        engine,
        "process_tree",
        {"host": "gw-acme-01", "pid": 7100, "ts": "2026-12-02T03:10:00Z"},
    )
    assert linux_pt.error is None
    assert linux_pt.output["events"] == []
    assert "Linux" in linux_pt.output["note"]

    # past_cases lookup
    pc_bad = execute_tool(engine, "past_cases", {})
    assert pc_bad.error is not None

    pc_ip = execute_tool(engine, "past_cases", {"ip": "185.220.101.44"})
    assert pc_ip.error is None
    assert pc_ip.output["count"] == 1
    assert pc_ip.output["cases"][0]["rule_id"] == "ssh_bruteforce_then_success"

    pc_user = execute_tool(engine, "past_cases", {"user": "j.miller"})
    assert pc_user.error is None
    assert pc_user.output["count"] >= 2  # S04 + S06

    engine.dispose()
