"""Database tables for the SOC triage app.

Uses standard SQLAlchemy types (no Postgres-only JSONB/arrays) so both
PostgreSQL in Docker and SQLite in local tests share the exact same schema.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator


def utcnow() -> datetime:
    return datetime.now(UTC)


class UTCDateTime(TypeDecorator[datetime]):
    """Store every timestamp in UTC and always return a timezone-aware datetime."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    def process_result_value(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class Base(DeclarativeBase):
    pass


class Client(Base):
    """A small-office client whose logs and cases are tracked separately."""

    __tablename__ = "clients"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    timezone: Mapped[str] = mapped_column(String(64), default="UTC", nullable=False)

    sources: Mapped[list[Source]] = relationship(
        back_populates="client", cascade="all, delete-orphan"
    )
    cases: Mapped[list[Case]] = relationship(back_populates="client")


class Source(Base):
    """One tracked log file (tracks file position so re-running ingestion skips old lines)."""

    __tablename__ = "sources"
    __table_args__ = (UniqueConstraint("client_id", "path", name="uq_sources_client_path"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    client_id: Mapped[int] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), nullable=False
    )
    host: Mapped[str] = mapped_column(String(128), nullable=False)
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    path: Mapped[str] = mapped_column(String(512), nullable=False)
    inode: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    byte_offset: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    last_event_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    lines_ok: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    lines_failed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    client: Mapped[Client] = relationship(back_populates="sources")
    events: Mapped[list[Event]] = relationship(
        back_populates="source", cascade="all, delete-orphan"
    )


class Event(Base):
    """Normalized log line. Unique (source_id, line_no) ensures no duplicate storage."""

    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("source_id", "line_no", name="uq_events_source_line"),
        Index("ix_events_ts_utc", "ts_utc"),
        Index("ix_events_host", "host"),
        Index("ix_events_event_type", "event_type"),
        Index("ix_events_user", "user"),
        Index("ix_events_src_ip", "src_ip"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[int] = mapped_column(
        ForeignKey("sources.id", ondelete="CASCADE"), nullable=False
    )
    line_no: Mapped[int] = mapped_column(Integer, nullable=False)
    ts_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    host: Mapped[str] = mapped_column(String(128), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    user: Mapped[str | None] = mapped_column(String(128), nullable=True)
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    process: Mapped[str | None] = mapped_column(String(256), nullable=True)
    pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ppid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cmdline: Mapped[str | None] = mapped_column(Text, nullable=True)
    fields: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    raw_line: Mapped[str] = mapped_column(Text, nullable=False)

    source: Mapped[Source] = relationship(back_populates="events")


class Alert(Base):
    """Detection raised by a rule. Unique fingerprint stops duplicate alerts for the same event."""

    __tablename__ = "alerts"
    __table_args__ = (
        Index("ix_alerts_rule_id", "rule_id"),
        Index("ix_alerts_severity", "severity"),
        Index("ix_alerts_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(256), unique=True, nullable=False)
    entity: Mapped[str] = mapped_column(String(256), nullable=False)
    window_start: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    window_end: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    evidence_event_ids: Mapped[list[int]] = mapped_column(JSON, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)

    case: Mapped[Case | None] = relationship(back_populates="alert", uselist=False)


class User(Base):
    """Analyst or admin account for the web console."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="analyst", nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)


class Case(Base):
    """Analyst work item created for each alert (holds AI verdict, timeline, and human review)."""

    __tablename__ = "cases"
    __table_args__ = (
        Index("ix_cases_status", "status"),
        Index("ix_cases_triage_state", "triage_state"),
        Index("ix_cases_client_id", "client_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[int] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    client_id: Mapped[int] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False)
    triage_state: Mapped[str] = mapped_column(String(32), default="queued", nullable=False)
    agent_verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    agent_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    agent_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    timeline: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True)
    next_steps: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    analyst_verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    assignee_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    close_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    close_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, default=utcnow, onupdate=utcnow, nullable=False
    )

    alert: Mapped[Alert] = relationship(back_populates="case")
    client: Mapped[Client] = relationship(back_populates="cases")
    assignee: Mapped[User | None] = relationship()
    history: Mapped[list[CaseHistory]] = relationship(
        back_populates="case", cascade="all, delete-orphan", order_by="CaseHistory.ts"
    )
    comments: Mapped[list[Comment]] = relationship(
        back_populates="case", cascade="all, delete-orphan", order_by="Comment.ts"
    )
    agent_runs: Mapped[list[AgentRun]] = relationship(
        back_populates="case", cascade="all, delete-orphan", order_by="AgentRun.started_at"
    )


class CaseHistory(Base):
    """Append-only audit trail recording every status, assignment, and verdict change."""

    __tablename__ = "case_history"
    __table_args__ = (Index("ix_case_history_case_id", "case_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    ts: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    field: Mapped[str | None] = mapped_column(String(64), nullable=True)
    old_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    new_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    case: Mapped[Case] = relationship(back_populates="history")
    user: Mapped[User | None] = relationship()


class Comment(Base):
    """Free-text investigation note added by an analyst on a case."""

    __tablename__ = "comments"
    __table_args__ = (Index("ix_comments_case_id", "case_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    ts: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)

    case: Mapped[Case] = relationship(back_populates="comments")
    user: Mapped[User] = relationship()


class AgentRun(Base):
    """Summary of one AI triage attempt (model, token usage, total time, success or error)."""

    __tablename__ = "agent_runs"
    __table_args__ = (Index("ix_agent_runs_case_id", "case_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), nullable=False)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    prompt_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    completion_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tool_calls: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    case: Mapped[Case] = relationship(back_populates="agent_runs")
    steps: Mapped[list[AgentStep]] = relationship(
        back_populates="run", cascade="all, delete-orphan", order_by="AgentStep.idx"
    )


class AgentStep(Base):
    """One step inside an AgentRun (system/user prompt, tool call, tool result, or AI reply)."""

    __tablename__ = "agent_steps"
    __table_args__ = (Index("ix_agent_steps_run_id", "run_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[int] = mapped_column(
        ForeignKey("agent_runs.id", ondelete="CASCADE"), nullable=False
    )
    idx: Mapped[int] = mapped_column(Integer, nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    content: Mapped[str | None] = mapped_column(Text, nullable=True)
    tool_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    tool_args: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    tool_result: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)

    run: Mapped[AgentRun] = relationship(back_populates="steps")


class IpReputation(Base):
    """Local threat-intel lookup table loaded from CSV (bad IPs and internal office ranges)."""

    __tablename__ = "ip_reputation"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ip_or_cidr: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)


class LoginAttempt(Base):
    """Persistent failed-login counter rows for rate limiting across restarts."""

    __tablename__ = "login_attempts"
    __table_args__ = (Index("ix_login_attempts_key_ts", "rate_key", "attempted_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rate_key: Mapped[str] = mapped_column(String(256), nullable=False)
    attempted_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
