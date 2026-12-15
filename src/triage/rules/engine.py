"""Rule evaluation engine that scans normalized events and opens Alerts and Cases.

Each candidate alert gets a unique fingerprint so re-running rules never creates duplicates.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.orm import Session

from triage.models import Alert, Case, CaseHistory, Client, Event, Source
from triage.rules.loader import EventMatcher, RuleSpec, SequenceFollowup, load_rules


@dataclass(slots=True)
class EventRow:
    id: int
    client_id: int
    client_tz: str
    ts_utc: datetime
    host: str
    event_type: str
    user: str | None
    src_ip: str | None
    process: str | None
    cmdline: str | None
    fields: dict[str, Any]


@dataclass(slots=True)
class RuleEvalResult:
    rules_loaded: int = 0
    alerts_created: int = 0
    cases_created: int = 0
    alert_ids: list[int] = field(default_factory=list)


def _basename(path_val: str | None) -> str:
    if not path_val:
        return ""
    return path_val.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _matches_matcher(
    ev: EventRow,
    matcher: EventMatcher | SequenceFollowup,
) -> bool:
    """Check whether one event satisfies all filters in a rule matcher."""
    allowed_types = list(matcher.event_types)
    if matcher.event_type:
        allowed_types.append(matcher.event_type)
    if ev.event_type not in allowed_types:
        return False

    for k, expected in matcher.fields_eq.items():
        if ev.fields.get(k) != expected:
            return False

    for k, allowed in matcher.fields_in.items():
        if ev.fields.get(k) not in allowed:
            return False

    if isinstance(matcher, EventMatcher):
        if matcher.user_not_in and (ev.user or "").lower() in {
            u.lower() for u in matcher.user_not_in
        }:
            return False

        if matcher.process_in:
            proc_name = _basename(ev.process)
            if proc_name not in {p.lower() for p in matcher.process_in}:
                return False

        if matcher.parent_process_in:
            parent_name = _basename(ev.fields.get("parent_process"))
            if parent_name not in {p.lower() for p in matcher.parent_process_in}:
                return False

        if matcher.cmdline_regex_any:
            cmd = ev.cmdline or ""
            if not any(
                re.search(pat, cmd, flags=re.IGNORECASE) for pat in matcher.cmdline_regex_any
            ):
                return False

        if matcher.local_hours_outside is not None:
            start_h, end_h = matcher.local_hours_outside
            local_hour = ev.ts_utc.astimezone(ZoneInfo(ev.client_tz)).hour
            if start_h <= local_hour < end_h:
                return False

    return True


def _group_key(ev: EventRow, group_by: list[str]) -> tuple[Any, ...] | None:
    """Build correlation key (e.g. client + src_ip) for grouping related events together."""
    parts: list[Any] = []
    for key in group_by:
        if key == "client_id":
            parts.append(ev.client_id)
        elif key == "host":
            parts.append(ev.host)
        elif key == "src_ip":
            if not ev.src_ip:
                return None
            parts.append(ev.src_ip)
        elif key == "user":
            if not ev.user:
                return None
            parts.append(ev.user)
        elif key.startswith("fields."):
            f_val = ev.fields.get(key.split(".", 1)[1])
            if f_val is None:
                return None
            parts.append(str(f_val))
        else:
            return None
    return tuple(parts)


def _entity_label(ev: EventRow, group_by: list[str]) -> str:
    non_client = [k for k in group_by if k != "client_id"]
    for k in non_client:
        if k == "src_ip" and ev.src_ip:
            return ev.src_ip
        if k == "user" and ev.user:
            return ev.user
        if k == "host":
            return ev.host
        if k.startswith("fields."):
            val = ev.fields.get(k.split(".", 1)[1])
            if val is not None:
                return str(val)
    return ev.host


@dataclass(slots=True)
class CandidateAlert:
    rule: RuleSpec
    client_id: int
    entity: str
    fingerprint: str
    window_start: datetime
    window_end: datetime
    evidence_event_ids: list[int]


def _eval_single(rule: RuleSpec, events: list[EventRow]) -> list[CandidateAlert]:
    """Single-event rule: raise an alert for every matching event."""
    assert rule.selection is not None
    candidates: list[CandidateAlert] = []
    for ev in events:
        if _matches_matcher(ev, rule.selection):
            entity = _entity_label(ev, rule.group_by)
            candidates.append(
                CandidateAlert(
                    rule=rule,
                    client_id=ev.client_id,
                    entity=entity,
                    fingerprint=f"{rule.id}:{ev.client_id}:{entity}:{ev.id}",
                    window_start=ev.ts_utc,
                    window_end=ev.ts_utc,
                    evidence_event_ids=[ev.id],
                )
            )
    return candidates


def _eval_threshold(rule: RuleSpec, events: list[EventRow]) -> list[CandidateAlert]:
    """Threshold rule: fire when at least N matching events occur within window_seconds."""
    assert rule.selection is not None
    sel = rule.selection
    window = timedelta(seconds=sel.window_seconds)
    grouped: dict[tuple[Any, ...], deque[EventRow]] = defaultdict(deque)
    candidates: list[CandidateAlert] = []
    cooldown_until: dict[tuple[Any, ...], datetime] = {}

    # Optional exclusion (skip 'failed_login_spike' if the user succeeded soon after).
    followup_by_key: dict[tuple[Any, ...], list[datetime]] = defaultdict(list)
    if rule.exclude_if_followup is not None:
        for ev in events:
            if _matches_matcher(ev, rule.exclude_if_followup):
                key = _group_key(ev, rule.group_by)
                if key is not None:
                    followup_by_key[key].append(ev.ts_utc)

    for ev in events:
        if not _matches_matcher(ev, sel):
            continue
        key = _group_key(ev, rule.group_by)
        if key is None:
            continue
        if key in cooldown_until and ev.ts_utc <= cooldown_until[key]:
            continue

        dq = grouped[key]
        dq.append(ev)
        cutoff = ev.ts_utc - window
        while dq and dq[0].ts_utc < cutoff:
            dq.popleft()

        if len(dq) >= sel.min_count:
            if rule.exclude_if_followup is not None:
                f_win = timedelta(seconds=rule.exclude_if_followup.within_seconds)
                if any(ev.ts_utc <= ts <= ev.ts_utc + f_win for ts in followup_by_key.get(key, [])):
                    continue

            ev_ids = [item.id for item in dq]
            entity = _entity_label(ev, rule.group_by)
            candidates.append(
                CandidateAlert(
                    rule=rule,
                    client_id=ev.client_id,
                    entity=entity,
                    fingerprint=f"{rule.id}:{ev.client_id}:{entity}:{dq[0].id}",
                    window_start=dq[0].ts_utc,
                    window_end=ev.ts_utc,
                    evidence_event_ids=ev_ids,
                )
            )
            cooldown_until[key] = ev.ts_utc + window
            dq.clear()

    return candidates


def _eval_sequence(rule: RuleSpec, events: list[EventRow]) -> list[CandidateAlert]:
    """Sequence rule: fire when 'first' happens N+ times followed by 'then' within window."""
    assert rule.first is not None and rule.then is not None
    first_m = rule.first
    then_m = rule.then
    first_window = timedelta(seconds=first_m.window_seconds)
    followup_window = timedelta(seconds=then_m.within_seconds)

    pending_first: dict[tuple[Any, ...], deque[EventRow]] = defaultdict(deque)
    candidates: list[CandidateAlert] = []

    for ev in events:
        key = _group_key(ev, rule.group_by)
        if key is None:
            continue

        if _matches_matcher(ev, first_m):
            dq = pending_first[key]
            dq.append(ev)
            cutoff = ev.ts_utc - max(first_window, followup_window)
            while dq and dq[0].ts_utc < cutoff:
                dq.popleft()
            continue

        if _matches_matcher(ev, then_m):
            dq = pending_first.get(key)
            if not dq:
                continue
            recent = [
                item for item in dq if ev.ts_utc - followup_window <= item.ts_utc <= ev.ts_utc
            ]
            if len(recent) >= first_m.min_count and (
                recent[-1].ts_utc - recent[0].ts_utc <= first_window
                or any(
                    recent[i + first_m.min_count - 1].ts_utc - recent[i].ts_utc <= first_window
                    for i in range(len(recent) - first_m.min_count + 1)
                )
            ):
                evidence_ids = [item.id for item in recent] + [ev.id]
                entity = _entity_label(ev, rule.group_by)
                candidates.append(
                    CandidateAlert(
                        rule=rule,
                        client_id=ev.client_id,
                        entity=entity,
                        fingerprint=f"{rule.id}:{ev.client_id}:{entity}:{ev.id}",
                        window_start=recent[0].ts_utc,
                        window_end=ev.ts_utc,
                        evidence_event_ids=evidence_ids,
                    )
                )
                dq.clear()

    return candidates


def evaluate_rules(session: Session, rules_dir: Path) -> RuleEvalResult:
    """Run all YAML rules on stored events and create Alerts + queued Cases for new hits."""
    rules = load_rules(rules_dir)
    result = RuleEvalResult(rules_loaded=len(rules))
    if not rules:
        return result

    stmt = (
        select(Event, Source.client_id, Client.timezone)
        .join(Source, Event.source_id == Source.id)
        .join(Client, Source.client_id == Client.id)
        .order_by(Event.ts_utc.asc(), Event.id.asc())
    )
    rows = [
        EventRow(
            id=ev.id,
            client_id=client_id,
            client_tz=client_tz,
            ts_utc=ev.ts_utc,
            host=ev.host,
            event_type=ev.event_type,
            user=ev.user,
            src_ip=ev.src_ip,
            process=ev.process,
            cmdline=ev.cmdline,
            fields=ev.fields or {},
        )
        for ev, client_id, client_tz in session.execute(stmt).all()
    ]
    if not rows:
        return result

    existing_fps = set(session.scalars(select(Alert.fingerprint)).all())

    evaluators = {
        "single": _eval_single,
        "threshold": _eval_threshold,
        "sequence": _eval_sequence,
    }

    for rule in rules:
        candidates = evaluators[rule.kind](rule, rows)
        for cand in candidates:
            if cand.fingerprint in existing_fps:
                continue
            existing_fps.add(cand.fingerprint)

            alert = Alert(
                rule_id=cand.rule.id,
                severity=cand.rule.severity,
                fingerprint=cand.fingerprint,
                entity=cand.entity,
                window_start=cand.window_start,
                window_end=cand.window_end,
                evidence_event_ids=cand.evidence_event_ids,
                status="open",
            )
            session.add(alert)
            session.flush()

            case = Case(
                alert_id=alert.id,
                client_id=cand.client_id,
                status="open",
                triage_state="queued",
            )
            session.add(case)
            session.flush()

            session.add(
                CaseHistory(
                    case_id=case.id,
                    user_id=None,
                    action="created",
                    field="status",
                    old_value=None,
                    new_value="open",
                    reason=f"Alert raised by rule '{cand.rule.id}'",
                )
            )
            result.alerts_created += 1
            result.cases_created += 1
            result.alert_ids.append(alert.id)

    session.flush()
    return result
