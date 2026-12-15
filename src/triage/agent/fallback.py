"""Rule-based fallback summary used whenever the local LLM is offline, slow, or broken."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from triage.models import Alert, Event
from triage.rules.loader import RuleSpec


@dataclass(slots=True)
class FallbackTriage:
    summary: str
    timeline: list[dict[str, Any]]
    next_steps: list[str]


def build_fallback_triage(
    *,
    alert: Alert,
    rule: RuleSpec | None,
    evidence_events: list[Event],
    error_reason: str,
) -> FallbackTriage:
    """Build a plain-English summary and timeline directly from the rule match events."""
    hosts = sorted({ev.host for ev in evidence_events if ev.host}) or ["unknown"]
    users = sorted({ev.user for ev in evidence_events if ev.user})
    ips = sorted({ev.src_ip for ev in evidence_events if ev.src_ip})

    title = rule.title if rule else alert.rule_id
    actor_parts: list[str] = []
    if users:
        actor_parts.append(f"user(s) {', '.join(users[:3])}")
    if ips:
        actor_parts.append(f"IP(s) {', '.join(ips[:3])}")
    actor_str = " involving " + " and ".join(actor_parts) if actor_parts else ""

    summary = (
        f"Automated LLM triage unavailable ({error_reason}). "
        f"Deterministic fallback summary: {alert.severity.upper()} rule '{title}' "
        f"({alert.rule_id}) matched {len(evidence_events)} event(s) for entity "
        f"'{alert.entity}' on host(s) {', '.join(hosts[:3])}{actor_str} between "
        f"{alert.window_start.strftime('%Y-%m-%d %H:%M:%S UTC')} and "
        f"{alert.window_end.strftime('%Y-%m-%d %H:%M:%S UTC')}."
    )

    timeline: list[dict[str, Any]] = []
    if evidence_events:
        first_ev = evidence_events[0]
        last_ev = evidence_events[-1]
        if len(evidence_events) == 1:
            timeline.append(
                {
                    "ts": first_ev.ts_utc.isoformat(),
                    "text": (
                        f"Matched {first_ev.event_type} on {first_ev.host} "
                        f"(entity: {alert.entity})."
                    ),
                    "evidence": [first_ev.id],
                }
            )
        else:
            timeline.append(
                {
                    "ts": first_ev.ts_utc.isoformat(),
                    "text": (
                        f"First matched event ({first_ev.event_type}) on {first_ev.host} "
                        f"in sequence of {len(evidence_events)} events."
                    ),
                    "evidence": [first_ev.id],
                }
            )
            timeline.append(
                {
                    "ts": last_ev.ts_utc.isoformat(),
                    "text": (
                        f"Final matched event ({last_ev.event_type}) on {last_ev.host} "
                        f"triggering '{alert.rule_id}'."
                    ),
                    "evidence": [last_ev.id],
                }
            )
    else:
        timeline.append(
            {
                "ts": alert.window_end.isoformat(),
                "text": f"Rule '{alert.rule_id}' fired for entity '{alert.entity}'.",
                "evidence": list(alert.evidence_event_ids or []),
            }
        )

    next_steps = [
        "Check local LLM runtime reachability on the Health page and click Retry Triage.",
        f"Inspect cited raw log lines for '{alert.entity}' in the Evidence Viewer.",
    ]
    return FallbackTriage(summary=summary, timeline=timeline, next_steps=next_steps)
