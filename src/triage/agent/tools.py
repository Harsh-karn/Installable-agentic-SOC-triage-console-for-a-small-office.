"""Read-only tools the triage agent can call while investigating an alert.

Safety rules enforced here:
- All DB queries run inside readonly_session_scope() (writes fail at DB level).
- Every tool argument is validated with Pydantic (extra fields rejected).
- Results are capped in row count and character size so prompts stay small.
- Real event_ids are returned so the loop can strip any hallucinated citations.
"""

from __future__ import annotations

import ipaddress
import json
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from triage.config import AgentConfig
from triage.db import readonly_session_scope
from triage.models import Alert, Case, Client, Event, IpReputation, Source


def _parse_ts(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _truncate_str(value: str | None, max_len: int = 400) -> str | None:
    if value is None:
        return None
    if len(value) <= max_len:
        return value
    return value[: max_len - 3] + "..."


class SearchLogsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str | None = Field(default=None, max_length=128)
    user: str | None = Field(default=None, max_length=128)
    ip: str | None = Field(default=None, max_length=64)
    event_type: str | None = Field(default=None, max_length=64)
    client_id: int | None = Field(default=None, ge=1)
    around_ts: str | None = Field(default=None, max_length=64)
    window_minutes: int = Field(default=30, ge=1, le=1440)
    limit: int = Field(default=20, ge=1, le=100)

    @model_validator(mode="after")
    def _require_filter(self) -> SearchLogsArgs:
        if not any([self.host, self.user, self.ip, self.event_type, self.around_ts]):
            raise ValueError(
                "At least one filter (host, user, ip, event_type, or around_ts) is required."
            )
        if self.around_ts is not None:
            _parse_ts(self.around_ts)
        return self


class IpReputationArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ip: str = Field(max_length=64)

    @field_validator("ip")
    @classmethod
    def _validate_ip(cls, v: str) -> str:
        ipaddress.ip_address(v.strip())
        return v.strip()


class ProcessTreeArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = Field(min_length=1, max_length=128)
    pid: int = Field(ge=0)
    ts: str = Field(max_length=64)
    window_minutes: int = Field(default=30, ge=1, le=240)

    @field_validator("ts")
    @classmethod
    def _validate_ts(cls, v: str) -> str:
        _parse_ts(v)
        return v


class PastCasesArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user: str | None = Field(default=None, max_length=128)
    ip: str | None = Field(default=None, max_length=64)
    host: str | None = Field(default=None, max_length=128)
    rule: str | None = Field(default=None, max_length=128)
    limit: int = Field(default=10, ge=1, le=50)

    @model_validator(mode="after")
    def _require_query(self) -> PastCasesArgs:
        if not any([self.user, self.ip, self.host, self.rule]):
            raise ValueError("At least one of user, ip, host, or rule is required.")
        return self


@dataclass(slots=True)
class ToolExecutionResult:
    tool_name: str
    output: dict[str, Any]
    returned_event_ids: set[int] = field(default_factory=set)
    duration_ms: int = 0
    error: str | None = None


def _serialize_event(ev: Event, client_tz: str) -> dict[str, Any]:
    local_str = ev.ts_utc.astimezone(ZoneInfo(client_tz)).strftime("%Y-%m-%d %H:%M:%S %Z")
    return {
        "event_id": ev.id,
        "ts_utc": ev.ts_utc.isoformat(),
        "local_time": local_str,
        "host": ev.host,
        "event_type": ev.event_type,
        "user": ev.user,
        "src_ip": ev.src_ip,
        "process": ev.process,
        "pid": ev.pid,
        "ppid": ev.ppid,
        "cmdline": _truncate_str(ev.cmdline, 300),
        "fields": ev.fields,
        "raw_line": _truncate_str(ev.raw_line, 350),
    }


def _run_search_logs(
    session: Session,
    args: SearchLogsArgs,
    cfg: AgentConfig,
) -> tuple[dict[str, Any], set[int]]:
    """Search normalized events by host, user, IP, event type, or time window."""
    effective_limit = min(args.limit, cfg.max_search_results)
    stmt = (
        select(Event, Client.timezone)
        .join(Source, Event.source_id == Source.id)
        .join(Client, Source.client_id == Client.id)
    )
    if args.host:
        stmt = stmt.where(Event.host == args.host)
    if args.user:
        stmt = stmt.where(Event.user == args.user)
    if args.ip:
        stmt = stmt.where(Event.src_ip == args.ip)
    if args.event_type:
        stmt = stmt.where(Event.event_type == args.event_type)
    if args.client_id is not None:
        stmt = stmt.where(Source.client_id == args.client_id)
    if args.around_ts:
        center = _parse_ts(args.around_ts)
        delta = timedelta(minutes=args.window_minutes)
        stmt = stmt.where(Event.ts_utc >= center - delta, Event.ts_utc <= center + delta)

    rows = session.execute(
        stmt.order_by(Event.ts_utc.asc(), Event.id.asc()).limit(effective_limit + 1)
    ).all()
    truncated = len(rows) > effective_limit
    rows = rows[:effective_limit]

    events = [_serialize_event(ev, tz) for ev, tz in rows]
    ev_ids = {ev.id for ev, _ in rows}
    return {
        "count": len(events),
        "truncated": truncated,
        "events": events,
    }, ev_ids


def _run_ip_reputation(
    session: Session,
    args: IpReputationArgs,
) -> tuple[dict[str, Any], set[int]]:
    """Check an IP against our local threat-intel CSV and flag internal private IPs."""
    ip_obj = ipaddress.ip_address(args.ip)
    is_private = bool(ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local)

    matches: list[dict[str, Any]] = []
    for row in session.scalars(select(IpReputation)).all():
        try:
            net = ipaddress.ip_network(row.ip_or_cidr, strict=False)
        except ValueError:
            continue
        if ip_obj in net:
            matches.append(
                {
                    "ip_or_cidr": row.ip_or_cidr,
                    "category": row.category,
                    "source": row.source,
                    "note": row.note,
                }
            )

    if is_private and not matches:
        matches.append(
            {
                "ip_or_cidr": "RFC1918/Private",
                "category": "private_internal",
                "source": "built_in",
                "note": "Private/internal network address",
            }
        )

    return {
        "ip": args.ip,
        "is_private": is_private,
        "matches": matches,
        "known_malicious": any(
            m["category"] not in ("private_internal", "private_rfc1918") for m in matches
        ),
    }, set()


def _run_process_tree(
    session: Session,
    args: ProcessTreeArgs,
    cfg: AgentConfig,
) -> tuple[dict[str, Any], set[int]]:
    """Walk parent and child processes around a Windows 4688 PID within a time window."""
    center = _parse_ts(args.ts)
    delta = timedelta(minutes=args.window_minutes)
    stmt = (
        select(Event, Client.timezone)
        .join(Source, Event.source_id == Source.id)
        .join(Client, Source.client_id == Client.id)
        .where(
            Event.host == args.host,
            Event.event_type == "windows_process_create",
            Event.ts_utc >= center - delta,
            Event.ts_utc <= center + delta,
        )
        .order_by(Event.ts_utc.asc(), Event.id.asc())
        .limit(200)
    )
    rows = session.execute(stmt).all()
    if not rows:
        return {
            "host": args.host,
            "root_pid": args.pid,
            "events": [],
            "tree_edges": [],
            "note": (
                "No Windows 4688 process creation events found on this host in window. "
                "Linux auth/syslog sources do not emit full pid/ppid process trees."
            ),
        }, set()

    by_pid: dict[int, list[tuple[Event, str]]] = {}
    children_of: dict[int, list[tuple[Event, str]]] = {}
    for ev, tz in rows:
        if ev.pid is not None:
            by_pid.setdefault(ev.pid, []).append((ev, tz))
        if ev.ppid is not None:
            children_of.setdefault(ev.ppid, []).append((ev, tz))

    selected: dict[int, tuple[Event, str]] = {}

    # Walk up parent PIDs (up to 6 levels deep) to see what launched the process.
    cur_pids = deque([args.pid])
    seen_ancestors: set[int] = set()
    for _ in range(6):
        if not cur_pids:
            break
        pid = cur_pids.popleft()
        if pid in seen_ancestors:
            continue
        seen_ancestors.add(pid)
        for ev, tz in by_pid.get(pid, []):
            selected[ev.id] = (ev, tz)
            if ev.ppid is not None and ev.ppid not in seen_ancestors:
                cur_pids.append(ev.ppid)

    # Walk down child PIDs (up to 6 levels deep) to see what it spawned next.
    desc_pids = deque([args.pid])
    seen_desc: set[int] = set()
    for _ in range(6):
        if not desc_pids:
            break
        pid = desc_pids.popleft()
        if pid in seen_desc:
            continue
        seen_desc.add(pid)
        for ev, tz in children_of.get(pid, []):
            selected[ev.id] = (ev, tz)
            if ev.pid is not None and ev.pid not in seen_desc:
                desc_pids.append(ev.pid)

    ordered = sorted(selected.values(), key=lambda pair: (pair[0].ts_utc, pair[0].id))
    ordered = ordered[: cfg.max_search_results]

    events = [_serialize_event(ev, tz) for ev, tz in ordered]
    edges = [
        {
            "event_id": ev.id,
            "ppid": ev.ppid,
            "pid": ev.pid,
            "process": ev.process,
            "parent_process": (ev.fields or {}).get("parent_process"),
            "cmdline": _truncate_str(ev.cmdline, 200),
        }
        for ev, _ in ordered
    ]
    ev_ids = {ev.id for ev, _ in ordered}
    return {
        "host": args.host,
        "root_pid": args.pid,
        "count": len(events),
        "events": events,
        "tree_edges": edges,
    }, ev_ids


def _run_past_cases(
    session: Session,
    args: PastCasesArgs,
) -> tuple[dict[str, Any], set[int]]:
    """Look up older cases for the same user, IP, host, or rule for context."""
    stmt = (
        select(Case, Alert, Client)
        .join(Alert, Case.alert_id == Alert.id)
        .join(Client, Case.client_id == Client.id)
        .order_by(Case.created_at.desc(), Case.id.desc())
    )
    if args.rule:
        stmt = stmt.where(Alert.rule_id == args.rule)

    matched: list[dict[str, Any]] = []
    all_rows = session.execute(stmt.limit(200)).all()

    host_event_ids: set[int] | None = None
    if args.host:
        host_event_ids = set(
            session.scalars(select(Event.id).where(Event.host == args.host).limit(2000)).all()
        )

    for case, alert, client in all_rows:
        if args.user and alert.entity != args.user:
            ev_ids = alert.evidence_event_ids or []
            if not ev_ids:
                continue
            has_user = session.scalar(
                select(Event.id).where(Event.id.in_(ev_ids), Event.user == args.user).limit(1)
            )
            if has_user is None:
                continue

        if args.ip and alert.entity != args.ip:
            ev_ids = alert.evidence_event_ids or []
            if not ev_ids:
                continue
            has_ip = session.scalar(
                select(Event.id).where(Event.id.in_(ev_ids), Event.src_ip == args.ip).limit(1)
            )
            if has_ip is None:
                continue

        if args.host:
            ev_ids = set(alert.evidence_event_ids or [])
            if alert.entity != args.host and not (host_event_ids and (ev_ids & host_event_ids)):
                continue

        matched.append(
            {
                "case_id": case.id,
                "alert_id": alert.id,
                "client": client.name,
                "rule_id": alert.rule_id,
                "severity": alert.severity,
                "entity": alert.entity,
                "status": case.status,
                "triage_state": case.triage_state,
                "agent_verdict": case.agent_verdict,
                "analyst_verdict": case.analyst_verdict,
                "close_reason": case.close_reason,
                "created_at": case.created_at.isoformat(),
            }
        )
        if len(matched) >= args.limit:
            break

    return {"count": len(matched), "cases": matched}, set()


def _cap_output(output: dict[str, Any], max_chars: int) -> dict[str, Any]:
    """Trim large event lists so tool responses fit inside the model's context window."""
    raw = json.dumps(output, default=str)
    if len(raw) <= max_chars:
        return output

    # Shrink event list progressively while preserving returned event structure
    if "events" in output and isinstance(output["events"], list):
        events = list(output["events"])
        while len(events) > 1:
            events.pop()
            candidate = {**output, "events": events, "count": len(events), "truncated": True}
            if len(json.dumps(candidate, default=str)) <= max_chars:
                return candidate
    return {
        "truncated": True,
        "summary_preview": raw[: max_chars - 50] + "...",
    }


def execute_tool(
    engine: Engine,
    tool_name: str,
    raw_args: dict[str, Any] | str,
    agent_cfg: AgentConfig | None = None,
) -> ToolExecutionResult:
    """Validate tool arguments and execute a read-only investigation tool."""
    cfg = agent_cfg or AgentConfig()
    started = time.perf_counter()

    if isinstance(raw_args, str):
        try:
            parsed_args = json.loads(raw_args) if raw_args.strip() else {}
        except json.JSONDecodeError as exc:
            return ToolExecutionResult(
                tool_name=tool_name,
                output={"error": f"Invalid JSON arguments: {exc}"},
                error=f"Invalid JSON arguments: {exc}",
            )
    elif isinstance(raw_args, dict):
        parsed_args = raw_args
    else:
        return ToolExecutionResult(
            tool_name=tool_name,
            output={"error": "Tool arguments must be a JSON object."},
            error="Tool arguments must be a JSON object.",
        )

    try:
        with readonly_session_scope(engine) as session:
            if tool_name == "search_logs":
                args = SearchLogsArgs.model_validate(parsed_args)
                out, ev_ids = _run_search_logs(session, args, cfg)
            elif tool_name == "ip_reputation":
                args_ip = IpReputationArgs.model_validate(parsed_args)
                out, ev_ids = _run_ip_reputation(session, args_ip)
            elif tool_name == "process_tree":
                args_pt = ProcessTreeArgs.model_validate(parsed_args)
                out, ev_ids = _run_process_tree(session, args_pt, cfg)
            elif tool_name == "past_cases":
                args_pc = PastCasesArgs.model_validate(parsed_args)
                out, ev_ids = _run_past_cases(session, args_pc)
            else:
                return ToolExecutionResult(
                    tool_name=tool_name,
                    output={"error": f"Unknown tool: {tool_name}"},
                    error=f"Unknown tool: {tool_name}",
                )
    except ValidationError as exc:
        elapsed = int((time.perf_counter() - started) * 1000)
        return ToolExecutionResult(
            tool_name=tool_name,
            output={"error": f"Invalid tool parameters: {exc.errors()}"},
            duration_ms=elapsed,
            error=str(exc),
        )

    capped = _cap_output(out, cfg.max_tool_output_chars)
    # Only count event_ids that actually survived capping!
    surviving_ids: set[int] = set()
    if "events" in capped and isinstance(capped["events"], list):
        surviving_ids = {int(item["event_id"]) for item in capped["events"] if "event_id" in item}
    elif ev_ids:
        surviving_ids = ev_ids

    elapsed = int((time.perf_counter() - started) * 1000)
    return ToolExecutionResult(
        tool_name=tool_name,
        output=capped,
        returned_event_ids=surviving_ids,
        duration_ms=elapsed,
    )


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "search_logs",
            "description": (
                "Search normalized security events by host, user, src_ip, event_type, "
                "or time window around an ISO UTC timestamp. Returns event records with event_id."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Exact hostname, e.g. gw-acme-01"},
                    "user": {"type": "string", "description": "Username involved in event"},
                    "ip": {"type": "string", "description": "Source IPv4/IPv6 address"},
                    "event_type": {
                        "type": "string",
                        "description": (
                            "Normalized event_type, e.g. ssh_login_failed, ssh_login_success, "
                            "sudo_command, windows_logon_failed, windows_logon_success, "
                            "windows_process_create, windows_user_created, "
                            "windows_group_member_added, windows_audit_log_cleared"
                        ),
                    },
                    "client_id": {"type": "integer", "description": "Optional client ID filter"},
                    "around_ts": {
                        "type": "string",
                        "description": "ISO-8601 UTC timestamp center (e.g. 2026-12-02T03:12:00Z)",
                    },
                    "window_minutes": {
                        "type": "integer",
                        "description": "Minutes before/after around_ts (default 30)",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum events to return (default 20, max 30)",
                    },
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ip_reputation",
            "description": (
                "Look up an IP address against the local threat-intelligence list and "
                "check whether it is a private/RFC1918 internal address."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "IPv4 or IPv6 address to check"},
                },
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "process_tree",
            "description": (
                "Reconstruct ancestor and child process relationships from Windows 4688 "
                "(windows_process_create) events for a real OS PID returned by search_logs. "
                "Do NOT pass Windows EventIDs (4624, 4720, 4732, 1102)."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Windows hostname, e.g. WS-RCPT-02"},
                    "pid": {"type": "integer", "description": "Process ID (decimal integer)"},
                    "ts": {
                        "type": "string",
                        "description": "ISO-8601 UTC timestamp near execution",
                    },
                    "window_minutes": {"type": "integer", "description": "Search window minutes"},
                },
                "required": ["host", "pid", "ts"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "past_cases",
            "description": (
                "Look up prior alerts and analyst/agent case verdicts for a "
                "user, IP, host, or rule."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "user": {"type": "string"},
                    "ip": {"type": "string"},
                    "host": {"type": "string"},
                    "rule": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
        },
    },
]
