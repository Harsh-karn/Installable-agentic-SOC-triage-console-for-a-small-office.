"""Health check collector for database status, Ollama availability, queue depth, and log sources."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from triage.agent.llm import OpenAICompatibleLLMClient
from triage.config import Settings
from triage.models import AgentRun, Alert, Case, Client, Event, Source


@dataclass(slots=True)
class SourceHealthRow:
    source_id: int
    client_name: str
    host: str
    source_type: str
    path: str
    lines_ok: int
    lines_failed: int
    byte_offset: int
    last_event_at: str
    lag_display: str


@dataclass(slots=True)
class HealthReport:
    db_ok: bool
    db_dialect: str
    db_latency_ms: int | None
    db_error: str | None
    counts: dict[str, int]
    llm: dict[str, Any]
    last_run: dict[str, Any] | None
    queue_depth: dict[str, int]
    worker_enabled: bool
    sources: list[SourceHealthRow] = field(default_factory=list)


def _format_lag(last_event: datetime | None, now: datetime) -> str:
    """Turn a timestamp difference into a short label like '5m' or '2h 10m'."""
    if last_event is None:
        return "never"
    delta_sec = max(0, int((now - last_event).total_seconds()))
    if delta_sec < 60:
        return f"{delta_sec}s"
    if delta_sec < 3600:
        return f"{delta_sec // 60}m"
    if delta_sec < 86400:
        return f"{delta_sec // 3600}h {(delta_sec % 3600) // 60}m"
    return f"{delta_sec // 86400}d {(delta_sec % 86400) // 3600}h"


def collect_health_status(
    session: Session,
    settings: Settings,
    *,
    llm_probe: dict[str, Any] | None = None,
) -> HealthReport:
    """Check DB latency, queue counts, Ollama reachability, and log source ingestion stats."""
    now = datetime.now(UTC)
    db_ok = False
    db_latency_ms: int | None = None
    db_error: str | None = None
    db_dialect = session.bind.dialect.name if session.bind is not None else "unknown"

    # Quick SELECT 1 ping to verify DB connectivity and measure latency.
    try:
        t0 = time.perf_counter()
        session.execute(text("SELECT 1"))
        db_latency_ms = int((time.perf_counter() - t0) * 1000)
        db_ok = True
    except Exception as exc:
        db_error = str(exc)

    counts = {
        "clients": int(session.scalar(select(func.count(Client.id))) or 0),
        "sources": int(session.scalar(select(func.count(Source.id))) or 0),
        "events": int(session.scalar(select(func.count(Event.id))) or 0),
        "alerts": int(session.scalar(select(func.count(Alert.id))) or 0),
        "cases": int(session.scalar(select(func.count(Case.id))) or 0),
    }

    state_rows = session.execute(
        select(Case.triage_state, func.count(Case.id)).group_by(Case.triage_state)
    ).all()
    queue_depth = {"queued": 0, "running": 0, "triaged": 0, "untriaged": 0}
    for state, cnt in state_rows:
        queue_depth[str(state)] = int(cnt)

    latest_run = session.scalar(select(AgentRun).order_by(AgentRun.id.desc()).limit(1))
    last_run_info: dict[str, Any] | None = None
    if latest_run is not None:
        last_run_info = {
            "id": latest_run.id,
            "case_id": latest_run.case_id,
            "model": latest_run.model,
            "status": latest_run.status,
            "duration_ms": latest_run.duration_ms,
            "started_at": latest_run.started_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "error": latest_run.error,
        }

    # Probe Ollama's /v1/models endpoint with a short timeout so /health never hangs.
    if llm_probe is None:
        llm_client = OpenAICompatibleLLMClient(
            settings.llm,
            api_key=settings.secrets.llm_api_key.get_secret_value(),
        )
        llm_probe = llm_client.check_health(timeout_seconds=2.0)

    src_rows = session.execute(
        select(Source, Client.name)
        .join(Client, Source.client_id == Client.id)
        .order_by(Client.name.asc(), Source.host.asc(), Source.path.asc())
    ).all()
    sources = [
        SourceHealthRow(
            source_id=src.id,
            client_name=cname,
            host=src.host,
            source_type=src.type,
            path=src.path,
            lines_ok=src.lines_ok,
            lines_failed=src.lines_failed,
            byte_offset=src.byte_offset,
            last_event_at=(
                src.last_event_at.strftime("%Y-%m-%d %H:%M:%S UTC")
                if src.last_event_at is not None
                else "never"
            ),
            lag_display=_format_lag(src.last_event_at, now),
        )
        for src, cname in src_rows
    ]

    return HealthReport(
        db_ok=db_ok,
        db_dialect=db_dialect,
        db_latency_ms=db_latency_ms,
        db_error=db_error,
        counts=counts,
        llm=llm_probe,
        last_run=last_run_info,
        queue_depth=queue_depth,
        worker_enabled=settings.agent.worker_enabled,
        sources=sources,
    )
