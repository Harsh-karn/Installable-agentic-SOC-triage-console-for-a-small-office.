"""Daily client SOC triage report builder and standalone printable HTML renderer."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from html import escape
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.orm import Session

from triage.models import Alert, Case, CaseHistory, Client, Event, Source, User


@dataclass(slots=True)
class DailyReportData:
    client_id: int
    client_name: str
    client_timezone: str
    report_date: date
    generated_at: str
    total_events: int
    total_alerts: int
    alerts_by_severity: dict[str, int]
    cases_by_verdict: dict[str, int]
    cases_by_status: dict[str, int]
    top_ips: list[tuple[str, int]] = field(default_factory=list)
    top_hosts: list[tuple[str, int]] = field(default_factory=list)
    overrides: list[dict[str, Any]] = field(default_factory=list)
    attention_items: list[dict[str, Any]] = field(default_factory=list)
    all_cases: list[dict[str, Any]] = field(default_factory=list)


def resolve_default_report_date(session: Session, client_id: int, client_tz: str) -> date:
    """Return latest alert date in client's timezone if alerts exist, else today in client_tz."""
    latest_end = session.scalar(
        select(Alert.window_end)
        .join(Case, Case.alert_id == Alert.id)
        .where(Case.client_id == client_id)
        .order_by(Alert.window_end.desc())
        .limit(1)
    )
    tz = ZoneInfo(client_tz)
    if latest_end is not None:
        return latest_end.astimezone(tz).date()
    return datetime.now(UTC).astimezone(tz).date()


def build_daily_report(
    session: Session,
    *,
    client: Client,
    report_date: date,
) -> DailyReportData:
    """Aggregate alerts, verdicts, top IPs/hosts, overrides, and attention items for one day."""
    tz = ZoneInfo(client.timezone)
    local_start = datetime.combine(report_date, time.min, tzinfo=tz)
    local_end = local_start + timedelta(days=1)
    start_utc = local_start.astimezone(UTC)
    end_utc = local_end.astimezone(UTC)

    # Events in window for this client
    events_in_day = session.execute(
        select(Event.host, Event.src_ip)
        .join(Source, Event.source_id == Source.id)
        .where(
            Source.client_id == client.id,
            Event.ts_utc >= start_utc,
            Event.ts_utc < end_utc,
        )
    ).all()

    ip_counts: Counter[str] = Counter()
    host_counts: Counter[str] = Counter()
    for host, src_ip in events_in_day:
        if host:
            host_counts[host] += 1
        if src_ip:
            ip_counts[src_ip] += 1

    # Cases whose alert window_end falls in this day
    case_rows = session.execute(
        select(Case, Alert)
        .join(Alert, Case.alert_id == Alert.id)
        .where(
            Case.client_id == client.id,
            Alert.window_end >= start_utc,
            Alert.window_end < end_utc,
        )
        .order_by(Alert.window_end.asc(), Case.id.asc())
    ).all()

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    verdict_counts = {
        "malicious": 0,
        "suspicious": 0,
        "benign": 0,
        "untriaged": 0,
        "pending": 0,
    }
    status_counts = {"open": 0, "in_progress": 0, "closed": 0}

    attention_items: list[dict[str, Any]] = []
    all_cases: list[dict[str, Any]] = []

    for case, alert in case_rows:
        sev_counts[alert.severity] = sev_counts.get(alert.severity, 0) + 1
        status_counts[case.status] = status_counts.get(case.status, 0) + 1

        effective = case.analyst_verdict or case.agent_verdict or "pending"
        verdict_counts[effective] = verdict_counts.get(effective, 0) + 1

        row = {
            "case_id": case.id,
            "rule_id": alert.rule_id,
            "severity": alert.severity,
            "entity": alert.entity,
            "status": case.status,
            "triage_state": case.triage_state,
            "agent_verdict": case.agent_verdict or "-",
            "analyst_verdict": case.analyst_verdict or "-",
            "effective_verdict": effective,
            "summary": case.agent_summary or "",
            "window_end_local": alert.window_end.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S %Z"),
        }
        all_cases.append(row)

        if case.status != "closed" and (
            case.triage_state == "untriaged"
            or alert.severity in ("critical", "high")
            or effective in ("malicious", "suspicious", "untriaged", "pending")
        ):
            attention_items.append(row)

    # Analyst verdict overrides on cases for this client (created or overridden on this day)
    case_ids_day = [c.id for c, _ in case_rows]
    user_map = {u.id: u.username for u in session.scalars(select(User)).all()}

    override_rows: list[CaseHistory] = []
    if case_ids_day:
        override_rows = list(
            session.scalars(
                select(CaseHistory)
                .where(
                    CaseHistory.action == "verdict_override",
                    (
                        CaseHistory.case_id.in_(case_ids_day)
                        | ((CaseHistory.ts >= start_utc) & (CaseHistory.ts < end_utc))
                    ),
                )
                .order_by(CaseHistory.ts.desc())
            ).all()
        )
    else:
        override_rows = list(
            session.scalars(
                select(CaseHistory)
                .join(Case, CaseHistory.case_id == Case.id)
                .where(
                    Case.client_id == client.id,
                    CaseHistory.action == "verdict_override",
                    CaseHistory.ts >= start_utc,
                    CaseHistory.ts < end_utc,
                )
                .order_by(CaseHistory.ts.desc())
            ).all()
        )

    # Keep overrides belonging to this client
    client_case_ids = set(session.scalars(select(Case.id).where(Case.client_id == client.id)).all())
    overrides = [
        {
            "case_id": h.case_id,
            "actor": user_map.get(h.user_id, "system") if h.user_id else "system",
            "old_value": h.old_value or "-",
            "new_value": h.new_value or "-",
            "reason": h.reason or "-",
            "ts": h.ts.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S %Z"),
        }
        for h in override_rows
        if h.case_id in client_case_ids
    ]

    return DailyReportData(
        client_id=client.id,
        client_name=client.name,
        client_timezone=client.timezone,
        report_date=report_date,
        generated_at=datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        total_events=len(events_in_day),
        total_alerts=len(case_rows),
        alerts_by_severity=sev_counts,
        cases_by_verdict=verdict_counts,
        cases_by_status=status_counts,
        top_ips=ip_counts.most_common(10),
        top_hosts=host_counts.most_common(10),
        overrides=overrides,
        attention_items=attention_items,
        all_cases=all_cases,
    )


def render_standalone_report_html(report: DailyReportData) -> str:
    """Render a self-contained printable HTML daily report for CLI export."""
    sev_rows = "".join(
        f"<tr><td>{escape(k)}</td><td><strong>{v}</strong></td></tr>"
        for k, v in report.alerts_by_severity.items()
    )
    verdict_rows = "".join(
        f"<tr><td>{escape(k)}</td><td><strong>{v}</strong></td></tr>"
        for k, v in report.cases_by_verdict.items()
    )
    status_rows = "".join(
        f"<tr><td>{escape(k)}</td><td><strong>{v}</strong></td></tr>"
        for k, v in report.cases_by_status.items()
    )
    ip_rows = (
        "".join(
            f"<tr><td><code>{escape(ip)}</code></td><td>{cnt}</td></tr>"
            for ip, cnt in report.top_ips
        )
        or "<tr><td colspan='2'>No external/internal source IPs recorded on this date.</td></tr>"
    )
    host_rows = (
        "".join(
            f"<tr><td><code>{escape(h)}</code></td><td>{cnt}</td></tr>"
            for h, cnt in report.top_hosts
        )
        or "<tr><td colspan='2'>No host events recorded on this date.</td></tr>"
    )
    override_rows = (
        "".join(
            f"<tr><td>#{o['case_id']}</td><td>{escape(o['actor'])}</td>"
            f"<td>{escape(o['old_value'])} &rarr; {escape(o['new_value'])}</td>"
            f"<td>{escape(o['reason'])}</td><td>{escape(o['ts'])}</td></tr>"
            for o in report.overrides
        )
        or "<tr><td colspan='5'>No analyst verdict overrides recorded.</td></tr>"
    )
    attention_rows = (
        "".join(
            f"<tr><td>#{c['case_id']}</td><td>{escape(c['severity'])}</td>"
            f"<td><code>{escape(c['rule_id'])}</code></td><td><code>{escape(c['entity'])}</code></td>"
            f"<td>{escape(c['triage_state'])}</td><td>{escape(c['effective_verdict'])}</td>"
            f"<td>{escape(c['summary'])}</td></tr>"
            for c in report.attention_items
        )
        or "<tr><td colspan='7'>No open items requiring immediate attention.</td></tr>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Daily SOC Report — {escape(report.client_name)} ({report.report_date.isoformat()})</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      color: #111827; margin: 2rem; line-height: 1.45;
    }}
    h1, h2 {{ margin: 0 0 0.5rem; }}
    .meta {{ color: #4b5563; font-size: 0.9rem; margin-bottom: 1.5rem; }}
    .grid {{
      display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; margin-bottom: 1.5rem;
    }}
    table {{ width: 100%; border-collapse: collapse; margin-bottom: 1.5rem; font-size: 0.88rem; }}
    th, td {{
      border: 1px solid #d1d5db; padding: 0.45rem 0.6rem; text-align: left; vertical-align: top;
    }}
    th {{ background: #f3f4f6; }}
    @media print {{ body {{ margin: 0.8cm; }} }}
  </style>
</head>
<body>
  <h1>Daily SOC Triage Report &mdash; {escape(report.client_name)}</h1>
  <div class="meta">
    Date: <strong>{report.report_date.isoformat()}</strong>
    ({escape(report.client_timezone)}) &middot;
    Events: <strong>{report.total_events}</strong> &middot;
    Alerts/Cases: <strong>{report.total_alerts}</strong> &middot;
    Generated: {escape(report.generated_at)}
  </div>
  <div class="grid">
    <table>
      <thead><tr><th colspan="2">Alerts by Severity</th></tr></thead>
      <tbody>{sev_rows}</tbody>
    </table>
    <table>
      <thead><tr><th colspan="2">Cases by Verdict</th></tr></thead>
      <tbody>{verdict_rows}</tbody>
    </table>
    <table>
      <thead><tr><th colspan="2">Open vs Closed</th></tr></thead>
      <tbody>{status_rows}</tbody>
    </table>
  </div>
  <h2>Items Needing Attention</h2>
  <table>
    <thead><tr><th>Case</th><th>Severity</th><th>Rule</th><th>Entity</th><th>Triage</th><th>Verdict</th><th>Summary</th></tr></thead>
    <tbody>{attention_rows}</tbody>
  </table>
  <div class="grid" style="grid-template-columns: 1fr 1fr;">
    <table>
      <thead><tr><th>Top Source IP</th><th>Events</th></tr></thead>
      <tbody>{ip_rows}</tbody>
    </table>
    <table>
      <thead><tr><th>Top Host</th><th>Events</th></tr></thead>
      <tbody>{host_rows}</tbody>
    </table>
  </div>
  <h2>Analyst Verdict Overrides</h2>
  <table>
    <thead><tr><th>Case</th><th>Analyst</th><th>Change</th><th>Reason</th><th>Time</th></tr></thead>
    <tbody>{override_rows}</tbody>
  </table>
</body>
</html>
"""
