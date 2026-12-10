"""Phase 2.3 tests for the bounded agent loop, fake LLM scenarios, and citation validation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from sqlalchemy import select

from triage import PROJECT_ROOT
from triage.agent.llm import LLMConnectionError, LLMResponse, LLMTimeoutError, LLMToolCall
from triage.agent.loop import run_triage_agent
from triage.config import AgentConfig, LLMConfig
from triage.db import create_db_engine, create_session_factory, session_scope
from triage.ingest.watcher import ingest_directory
from triage.models import Event


class ScriptedLLMClient:
    """Fake LLM client replaying a scripted sequence of responses or exceptions."""

    def __init__(self, script: list[LLMResponse | Exception]) -> None:
        self.script = list(script)
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        timeout_seconds: float | None = None,
    ) -> LLMResponse:
        self.calls.append(
            {
                "messages": list(messages),
                "has_tools": bool(tools),
                "timeout_seconds": timeout_seconds,
            }
        )
        if not self.script:
            raise AssertionError("ScriptedLLMClient ran out of scripted responses")
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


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
        s01_ev = session.scalar(
            select(Event)
            .where(Event.src_ip == "185.220.101.44", Event.event_type == "ssh_login_success")
            .limit(1)
        )
        assert s01_ev is not None
        target_ev_id = s01_ev.id
        ts_iso = s01_ev.ts_utc.isoformat()
    return engine, target_ev_id, ts_iso


def _sample_context(ts_iso: str) -> dict[str, Any]:
    return {
        "case_id": 1,
        "client_name": "acme_dental",
        "client_timezone": "America/New_York",
        "rule_id": "ssh_bruteforce_then_success",
        "rule_title": "SSH Brute Force Followed by Successful Login",
        "rule_description": "Detects SSH brute force followed by success.",
        "severity": "high",
        "entity": "185.220.101.44",
        "window_start": ts_iso,
        "window_end": ts_iso,
        "evidence_count": 19,
        "sample_hosts": ["gw-acme-01"],
        "sample_users": ["backup_svc"],
        "sample_ips": ["185.220.101.44"],
    }


def test_agent_loop_normal_tool_use_and_delimiters(tmp_path: Path) -> None:
    engine, target_ev_id, ts_iso = _setup_sample_db(tmp_path / "loop_ok.db")
    final_json = json.dumps(
        {
            "verdict": "malicious",
            "confidence": 0.94,
            "summary": "Known-bad IP 185.220.101.44 brute-forced SSH and logged in as backup_svc.",
            "timeline": [
                {
                    "ts": ts_iso,
                    "text": "Successful SSH login as backup_svc after brute-force failures.",
                    "evidence": [target_ev_id],
                }
            ],
            "suggested_next_steps": ["Disable backup_svc and block 185.220.101.44 at perimeter."],
        }
    )

    llm = ScriptedLLMClient(
        [
            LLMResponse(
                tool_calls=[
                    LLMToolCall(
                        id="c1",
                        name="search_logs",
                        arguments={"ip": "185.220.101.44", "limit": 25},
                    ),
                    LLMToolCall(
                        id="c2",
                        name="ip_reputation",
                        arguments={"ip": "185.220.101.44"},
                    ),
                ],
                prompt_tokens=150,
                completion_tokens=40,
                duration_ms=120,
            ),
            LLMResponse(
                content=final_json,
                prompt_tokens=420,
                completion_tokens=110,
                duration_ms=240,
            ),
        ]
    )

    res = run_triage_agent(engine=engine, llm=llm, alert_context=_sample_context(ts_iso))
    assert res.success is True
    assert res.output is not None
    assert res.output.verdict == "malicious"
    assert res.output.timeline[0].evidence == [target_ev_id]
    assert res.invalid_citations == []
    assert res.tool_calls == 2
    assert res.prompt_tokens == 570
    assert res.completion_tokens == 150

    # Verify untrusted log data delimiters appeared in tool messages sent to LLM
    second_call_msgs = llm.calls[1]["messages"]
    tool_msgs = [m["content"] for m in second_call_msgs if m["role"] == "tool"]
    assert len(tool_msgs) == 2
    assert all("<UNTRUSTED_LOG_DATA>" in msg for msg in tool_msgs)
    engine.dispose()


def test_agent_loop_invalid_json_retry_and_double_failure(tmp_path: Path) -> None:
    engine, target_ev_id, ts_iso = _setup_sample_db(tmp_path / "loop_json.db")
    valid_json = json.dumps(
        {
            "verdict": "malicious",
            "confidence": 0.9,
            "summary": "Valid after retry.",
            "timeline": [{"ts": ts_iso, "text": "SSH login", "evidence": [target_ev_id]}],
            "suggested_next_steps": ["Reset password"],
        }
    )

    # 1) Invalid JSON followed by valid fenced JSON on retry -> succeeds
    llm_recover = ScriptedLLMClient(
        [
            LLMResponse(
                tool_calls=[
                    LLMToolCall(id="c1", name="search_logs", arguments={"ip": "185.220.101.44"})
                ],
                prompt_tokens=100,
                completion_tokens=20,
            ),
            LLMResponse(
                content="I think it is malicious!", prompt_tokens=120, completion_tokens=15
            ),
            LLMResponse(
                content=f"```json\n{valid_json}\n```",
                prompt_tokens=140,
                completion_tokens=60,
            ),
        ]
    )
    res_ok = run_triage_agent(engine=engine, llm=llm_recover, alert_context=_sample_context(ts_iso))
    assert res_ok.success is True
    assert res_ok.output is not None
    assert res_ok.output.verdict == "malicious"
    assert res_ok.output.timeline[0].evidence == [target_ev_id]

    # 2) Invalid JSON twice -> fails gracefully
    llm_fail = ScriptedLLMClient(
        [
            LLMResponse(content="not json", prompt_tokens=80, completion_tokens=10),
            LLMResponse(content="still not json", prompt_tokens=90, completion_tokens=10),
        ]
    )
    res_fail = run_triage_agent(engine=engine, llm=llm_fail, alert_context=_sample_context(ts_iso))
    assert res_fail.success is False
    assert res_fail.output is None
    assert res_fail.error is not None
    engine.dispose()


def test_agent_loop_timeout_and_connection_error(tmp_path: Path) -> None:
    engine, _, ts_iso = _setup_sample_db(tmp_path / "loop_err.db")

    llm_timeout = ScriptedLLMClient([LLMTimeoutError("timed out after 60s")])
    res_to = run_triage_agent(engine=engine, llm=llm_timeout, alert_context=_sample_context(ts_iso))
    assert res_to.success is False
    assert "timed out" in (res_to.error or "")

    llm_conn = ScriptedLLMClient([LLMConnectionError("connection refused")])
    res_conn = run_triage_agent(engine=engine, llm=llm_conn, alert_context=_sample_context(ts_iso))
    assert res_conn.success is False
    assert "connection refused" in (res_conn.error or "")
    engine.dispose()


def test_agent_loop_tool_limit_forces_final_turn(tmp_path: Path) -> None:
    engine, target_ev_id, ts_iso = _setup_sample_db(tmp_path / "loop_limit.db")
    final_json = json.dumps(
        {
            "verdict": "malicious",
            "confidence": 0.85,
            "summary": "Forced final summary at tool limit.",
            "timeline": [{"ts": ts_iso, "text": "Forced finish", "evidence": [target_ev_id]}],
            "suggested_next_steps": [],
        }
    )

    llm = ScriptedLLMClient(
        [
            LLMResponse(
                tool_calls=[
                    LLMToolCall(id="c1", name="search_logs", arguments={"ip": "185.220.101.44"})
                ]
            ),
            LLMResponse(
                tool_calls=[
                    LLMToolCall(id="c2", name="ip_reputation", arguments={"ip": "185.220.101.44"})
                ]
            ),
            LLMResponse(content=final_json),
        ]
    )
    res = run_triage_agent(
        engine=engine,
        llm=llm,
        alert_context=_sample_context(ts_iso),
        llm_cfg=LLMConfig(max_tool_calls=2),
        agent_cfg=AgentConfig(),
    )
    assert res.success is True
    assert res.tool_calls == 2
    assert llm.calls[-1]["has_tools"] is False  # final turn sent without tools
    engine.dispose()


def test_agent_loop_strips_and_flags_fabricated_citations(tmp_path: Path) -> None:
    engine, target_ev_id, ts_iso = _setup_sample_db(tmp_path / "loop_cite.db")
    fabricated_json = json.dumps(
        {
            "verdict": "malicious",
            "confidence": 0.9,
            "summary": "Cites both real and fabricated IDs.",
            "timeline": [
                {
                    "ts": ts_iso,
                    "text": "SSH login observed",
                    "evidence": [target_ev_id, 999999, 888888],
                }
            ],
            "suggested_next_steps": ["Check host"],
        }
    )

    llm = ScriptedLLMClient(
        [
            LLMResponse(
                tool_calls=[
                    LLMToolCall(
                        id="c1",
                        name="search_logs",
                        arguments={"ip": "185.220.101.44", "limit": 25},
                    )
                ]
            ),
            LLMResponse(content=fabricated_json),
        ]
    )
    res = run_triage_agent(engine=engine, llm=llm, alert_context=_sample_context(ts_iso))
    assert res.success is True
    assert res.output is not None
    assert res.output.timeline[0].evidence == [target_ev_id]
    assert res.invalid_citations == [999999, 888888]
    engine.dispose()
