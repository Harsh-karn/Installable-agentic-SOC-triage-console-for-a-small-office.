"""Phase 2.4 tests for trace persistence, severity queue ordering, worker, and fallback."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from sqlalchemy import select

from triage import PROJECT_ROOT
from triage.agent.llm import LLMConnectionError, LLMResponse, LLMToolCall
from triage.agent.worker import TriageWorker, process_pending_cases, retry_case_triage
from triage.config import Settings
from triage.db import create_db_engine, create_session_factory, session_scope
from triage.ingest.watcher import ingest_directory
from triage.models import AgentRun, AgentStep, Alert, Case, CaseHistory
from triage.rules.engine import evaluate_rules


class DynamicFakeLLM:
    """Fake LLM that runs one search_logs call, then cites the first returned event_id."""

    def __init__(self, fail_with: Exception | None = None) -> None:
        self.fail_with = fail_with

    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        timeout_seconds: float | None = None,
    ) -> LLMResponse:
        if self.fail_with is not None:
            raise self.fail_with

        tool_msgs = [m for m in messages if m.get("role") == "tool"]
        if not tool_msgs:
            user_text = messages[-1]["content"]
            # Extract window_end_utc from JSON inside <UNTRUSTED_LOG_DATA>
            start = user_text.find("{")
            end = user_text.rfind("}")
            ctx = json.loads(user_text[start : end + 1])
            return LLMResponse(
                tool_calls=[
                    LLMToolCall(
                        id="call_search",
                        name="search_logs",
                        arguments={
                            "around_ts": ctx["window_end_utc"],
                            "window_minutes": 15,
                            "limit": 10,
                        },
                    )
                ],
                prompt_tokens=110,
                completion_tokens=25,
                duration_ms=40,
            )

        # Parse returned event_id from tool output
        raw_tool = tool_msgs[-1]["content"]
        t_start = raw_tool.find("{")
        t_end = raw_tool.rfind("}")
        tool_json = json.loads(raw_tool[t_start : t_end + 1])
        events = tool_json.get("events", [])
        cited_ids = [events[0]["event_id"]] if events else []
        ts = events[0]["ts_utc"] if events else "2026-12-01T00:00:00Z"

        payload = {
            "verdict": "malicious",
            "confidence": 0.91,
            "summary": f"Triaged alert citing event {cited_ids}.",
            "timeline": [{"ts": ts, "text": "Observed rule match event.", "evidence": cited_ids}],
            "suggested_next_steps": ["Escalate to incident handler."],
        }
        return LLMResponse(
            content=json.dumps(payload),
            prompt_tokens=220,
            completion_tokens=65,
            duration_ms=80,
        )


def _setup_sample_db(tmp_path: Path, name: str = "worker.db"):
    db_path = tmp_path / name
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
    settings = Settings.model_validate({"database": {"sqlite_path": str(db_path)}})
    return engine, factory, settings


def test_severity_queue_order_and_trace_persistence(tmp_path: Path) -> None:
    engine, factory, settings = _setup_sample_db(tmp_path, "order.db")
    llm = DynamicFakeLLM()

    results = process_pending_cases(
        engine=engine,
        session_factory=factory,
        llm=llm,
        settings=settings,
    )
    assert len(results) == 12
    assert all(outcome == "triaged" for _, outcome in results)

    with session_scope(factory) as session:
        runs = session.scalars(select(AgentRun).order_by(AgentRun.id.asc())).all()
        assert len(runs) == 12

        # Verify critical cases ran before high, and high before medium
        severities = []
        for run in runs:
            case = session.get(Case, run.case_id)
            assert case is not None
            alert = session.get(Alert, case.alert_id)
            assert alert is not None
            severities.append(alert.severity)
            assert run.status == "completed"
            assert run.tool_calls == 1
            assert run.prompt_tokens == 330
            assert run.completion_tokens == 90
            steps = session.scalars(
                select(AgentStep).where(AgentStep.run_id == run.id).order_by(AgentStep.idx)
            ).all()
            assert len(steps) >= 5
            assert any(s.role == "tool" and s.tool_name == "search_logs" for s in steps)
            assert case.triage_state == "triaged"
            assert case.timeline and len(case.timeline[0]["evidence"]) == 1

        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        ranks = [rank[s] for s in severities]
        assert ranks == sorted(ranks)

    engine.dispose()


def test_offline_model_produces_untriaged_fallback_and_retry_recovers(tmp_path: Path) -> None:
    engine, factory, settings = _setup_sample_db(tmp_path, "fallback.db")
    offline_llm = DynamicFakeLLM(fail_with=LLMConnectionError("Ollama connection refused"))

    results = process_pending_cases(
        engine=engine,
        session_factory=factory,
        llm=offline_llm,
        settings=settings,
        limit=2,
    )
    assert len(results) == 2
    assert all(outcome == "untriaged" for _, outcome in results)

    first_case_id = results[0][0]
    with session_scope(factory) as session:
        case = session.get(Case, first_case_id)
        assert case is not None
        assert case.triage_state == "untriaged"
        assert case.agent_verdict == "untriaged"
        assert case.agent_confidence == 0.0
        assert "Deterministic fallback summary" in (case.agent_summary or "")
        assert case.timeline and len(case.timeline[0]["evidence"]) >= 1

        failed_run = session.scalar(select(AgentRun).where(AgentRun.case_id == first_case_id))
        assert failed_run is not None
        assert failed_run.status == "failed"
        assert "connection refused" in (failed_run.error or "")

        assert retry_case_triage(session, first_case_id) is True

    # Recover LLM and process only the retried case (plus remaining queued, check first_case_id)
    recovered_llm = DynamicFakeLLM()
    process_pending_cases(
        engine=engine,
        session_factory=factory,
        llm=recovered_llm,
        settings=settings,
    )
    with session_scope(factory) as session:
        case = session.get(Case, first_case_id)
        assert case is not None
        assert case.triage_state == "triaged"
        assert case.agent_verdict == "malicious"

        runs = session.scalars(
            select(AgentRun).where(AgentRun.case_id == first_case_id).order_by(AgentRun.id)
        ).all()
        assert [r.status for r in runs] == ["failed", "completed"]

        actions = session.scalars(
            select(CaseHistory.action)
            .where(CaseHistory.case_id == first_case_id)
            .order_by(CaseHistory.id)
        ).all()
        assert "agent_fallback" in actions
        assert "triage_retry" in actions
        assert "agent_triaged" in actions

    engine.dispose()


def test_background_worker_thread_processes_and_stops_cleanly(tmp_path: Path) -> None:
    engine, factory, settings = _setup_sample_db(tmp_path, "bgworker.db")
    settings.agent.worker_poll_seconds = 0.05
    worker = TriageWorker(
        engine=engine,
        session_factory=factory,
        settings=settings,
        llm=DynamicFakeLLM(),
    )
    worker.start()
    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            with session_scope(factory) as session:
                triaged_count = len(
                    session.scalars(select(Case.id).where(Case.triage_state == "triaged")).all()
                )
            if triaged_count == 12:
                break
            time.sleep(0.05)
        assert triaged_count == 12
    finally:
        worker.stop(timeout=3.0)
        engine.dispose()
