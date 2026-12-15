"""Background triage queue and worker thread.

Runs one case at a time (highest severity first, then oldest) so a local LLM
isn't overloaded, saves full traces to agent_runs/agent_steps, and falls back
to marking a case 'untriaged' if the model is unavailable.
"""

from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, select
from sqlalchemy import case as sa_case
from sqlalchemy.orm import Session, sessionmaker

from triage import PROJECT_ROOT
from triage.agent.fallback import build_fallback_triage
from triage.agent.llm import LLMClient, OpenAICompatibleLLMClient
from triage.agent.loop import run_triage_agent
from triage.config import Settings
from triage.db import session_scope
from triage.models import AgentRun, AgentStep, Alert, Case, CaseHistory, Client, Event, utcnow
from triage.rules.loader import RuleSpec, load_rules

logger = logging.getLogger(__name__)

# Sort priority: critical (0) -> high (1) -> medium (2) -> low (3).
_SEVERITY_RANK_EXPR = sa_case(
    (Alert.severity == "critical", 0),
    (Alert.severity == "high", 1),
    (Alert.severity == "medium", 2),
    (Alert.severity == "low", 3),
    else_=4,
)


def _load_rules_map(rules_dir: Path | str) -> dict[str, RuleSpec]:
    p = Path(rules_dir)
    if not p.is_absolute():
        p = PROJECT_ROOT / p
    return {r.id: r for r in load_rules(p)}


def claim_next_queued_case_id(session: Session) -> int | None:
    """Select the highest-severity, oldest queued case ID."""
    stmt = (
        select(Case.id)
        .join(Alert, Case.alert_id == Alert.id)
        .where(Case.triage_state == "queued")
        .order_by(_SEVERITY_RANK_EXPR.asc(), Case.created_at.asc(), Case.id.asc())
        .limit(1)
    )
    return session.scalar(stmt)


def retry_case_triage(session: Session, case_id: int, *, user_id: int | None = None) -> bool:
    """Re-queue an untriaged or triaged case for automated triage."""
    case = session.get(Case, case_id)
    if case is None:
        return False
    if case.triage_state == "running":
        return False

    old_state = case.triage_state
    case.triage_state = "queued"
    session.add(
        CaseHistory(
            case_id=case.id,
            user_id=user_id,
            action="triage_retry",
            field="triage_state",
            old_value=old_state,
            new_value="queued",
            reason="Manual triage retry requested",
        )
    )
    session.flush()
    return True


def triage_case(
    *,
    engine: Engine,
    session_factory: sessionmaker[Session],
    case_id: int,
    llm: LLMClient,
    settings: Settings,
    rules_map: dict[str, RuleSpec] | None = None,
) -> str:
    """Run AI triage for one case, save every step to DB, or mark untriaged on failure."""
    rules_lookup = (
        rules_map if rules_map is not None else _load_rules_map(settings.ingest.rules_dir)
    )

    alert_context: dict[str, Any] = {}
    evidence_events: list[Event] = []
    alert_obj_id: int | None = None
    rule_spec: RuleSpec | None = None
    started_at = utcnow()

    with session_scope(session_factory) as session:
        case = session.get(Case, case_id)
        if case is None:
            return "missing"

        alert = session.get(Alert, case.alert_id)
        client = session.get(Client, case.client_id)
        if alert is None or client is None:
            return "missing"

        # Mark case as running first, then close the DB session before calling Ollama
        # so slow model calls never hold a database transaction open.
        case.triage_state = "running"
        alert_obj_id = alert.id
        rule_spec = rules_lookup.get(alert.rule_id)

        ev_ids = list(alert.evidence_event_ids or [])
        if ev_ids:
            evidence_events = list(
                session.scalars(
                    select(Event)
                    .where(Event.id.in_(ev_ids))
                    .order_by(Event.ts_utc.asc(), Event.id.asc())
                ).all()
            )

        sample_hosts = sorted({ev.host for ev in evidence_events if ev.host})[:5]
        sample_users = sorted({ev.user for ev in evidence_events if ev.user})[:5]
        sample_ips = sorted({ev.src_ip for ev in evidence_events if ev.src_ip})[:5]

        alert_context = {
            "case_id": case.id,
            "client_id": client.id,
            "client_name": client.name,
            "client_timezone": client.timezone,
            "rule_id": alert.rule_id,
            "rule_title": rule_spec.title if rule_spec else alert.rule_id,
            "rule_description": rule_spec.description if rule_spec else "",
            "severity": alert.severity,
            "entity": alert.entity,
            "window_start": alert.window_start.isoformat(),
            "window_end": alert.window_end.isoformat(),
            "evidence_count": len(ev_ids),
            "sample_hosts": sample_hosts,
            "sample_users": sample_users,
            "sample_ips": sample_ips,
        }

    loop_res = run_triage_agent(
        engine=engine,
        llm=llm,
        alert_context=alert_context,
        llm_cfg=settings.llm,
        agent_cfg=settings.agent,
    )

    with session_scope(session_factory) as session:
        case = session.get(Case, case_id)
        alert = session.get(Alert, alert_obj_id) if alert_obj_id is not None else None
        if case is None or alert is None:
            return "missing"

        run = AgentRun(
            case_id=case.id,
            model=settings.llm.model,
            status="completed" if loop_res.success else "failed",
            started_at=started_at,
            duration_ms=loop_res.duration_ms,
            prompt_tokens=loop_res.prompt_tokens,
            completion_tokens=loop_res.completion_tokens,
            tool_calls=loop_res.tool_calls,
            error=loop_res.error,
        )
        session.add(run)
        session.flush()

        for step in loop_res.steps:
            session.add(
                AgentStep(
                    run_id=run.id,
                    idx=step.idx,
                    role=step.role,
                    content=step.content,
                    tool_name=step.tool_name,
                    tool_args=step.tool_args,
                    tool_result=step.tool_result,
                    duration_ms=step.duration_ms,
                )
            )

        if loop_res.success and loop_res.output is not None:
            out = loop_res.output
            summary = out.summary
            reason = f"verdict={out.verdict} confidence={out.confidence:.2f}"
            if loop_res.invalid_citations:
                summary += (
                    f" [Note: {len(loop_res.invalid_citations)} invalid citation(s) "
                    f"stripped: {loop_res.invalid_citations}]"
                )
                reason += f"; stripped invalid citations {loop_res.invalid_citations}"

            case.triage_state = "triaged"
            case.agent_verdict = out.verdict
            case.agent_confidence = out.confidence
            case.agent_summary = summary
            case.timeline = [entry.model_dump() for entry in out.timeline]
            case.next_steps = list(out.suggested_next_steps)

            session.add(
                CaseHistory(
                    case_id=case.id,
                    user_id=None,
                    action="agent_triaged",
                    field="triage_state",
                    old_value="running",
                    new_value="triaged",
                    reason=reason,
                )
            )
            return "triaged"

        fallback = build_fallback_triage(
            alert=alert,
            rule=rule_spec,
            evidence_events=evidence_events,
            error_reason=loop_res.error or "unknown error",
        )
        case.triage_state = "untriaged"
        case.agent_verdict = "untriaged"
        case.agent_confidence = 0.0
        case.agent_summary = fallback.summary
        case.timeline = fallback.timeline
        case.next_steps = fallback.next_steps

        session.add(
            CaseHistory(
                case_id=case.id,
                user_id=None,
                action="agent_fallback",
                field="triage_state",
                old_value="running",
                new_value="untriaged",
                reason=loop_res.error or "Model triage failed",
            )
        )
        return "untriaged"


def process_pending_cases(
    *,
    engine: Engine,
    session_factory: sessionmaker[Session],
    llm: LLMClient,
    settings: Settings,
    limit: int | None = None,
) -> list[tuple[int, str]]:
    """Process queued cases in severity order until queue is empty or `limit` reached."""
    rules_map = _load_rules_map(settings.ingest.rules_dir)
    processed: list[tuple[int, str]] = []

    while limit is None or len(processed) < limit:
        with session_scope(session_factory) as session:
            next_id = claim_next_queued_case_id(session)
        if next_id is None:
            break
        outcome = triage_case(
            engine=engine,
            session_factory=session_factory,
            case_id=next_id,
            llm=llm,
            settings=settings,
            rules_map=rules_map,
        )
        processed.append((next_id, outcome))

    return processed


class TriageWorker:
    """Single-threaded background worker polling the DB queue for queued cases."""

    def __init__(
        self,
        *,
        engine: Engine,
        session_factory: sessionmaker[Session],
        settings: Settings,
        llm: LLMClient | None = None,
    ) -> None:
        self.engine = engine
        self.session_factory = session_factory
        self.settings = settings
        self.llm: LLMClient = llm or OpenAICompatibleLLMClient(
            settings.llm,
            api_key=settings.secrets.llm_api_key.get_secret_value(),
        )
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="soc-triage-worker",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)

    def _run_loop(self) -> None:
        rules_map = _load_rules_map(self.settings.ingest.rules_dir)
        poll = float(self.settings.agent.worker_poll_seconds)

        while not self._stop_event.is_set():
            try:
                with session_scope(self.session_factory) as session:
                    next_id = claim_next_queued_case_id(session)
                if next_id is not None:
                    triage_case(
                        engine=self.engine,
                        session_factory=self.session_factory,
                        case_id=next_id,
                        llm=self.llm,
                        settings=self.settings,
                        rules_map=rules_map,
                    )
                    continue
            except Exception:
                logger.exception("Unhandled error in triage worker loop")

            self._stop_event.wait(timeout=poll)
