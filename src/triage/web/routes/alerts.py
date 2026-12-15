"""Alert and Case queue page (`/alerts`) with severity/time sorting and filters."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse
from sqlalchemy import case as sa_case
from sqlalchemy import select

from triage.models import Alert, Case, Client, User
from triage.web.auth import require_html_user

router = APIRouter()

_ALLOWED_STATUSES = {"", "open", "in_progress", "closed"}
_ALLOWED_SEVERITIES = {"", "critical", "high", "medium", "low"}
_ALLOWED_TRIAGE_STATES = {"", "queued", "running", "triaged", "untriaged"}
_ALLOWED_SORTS = {"severity", "time_desc", "time_asc"}

_SEVERITY_ORDER = sa_case(
    (Alert.severity == "critical", 0),
    (Alert.severity == "high", 1),
    (Alert.severity == "medium", 2),
    (Alert.severity == "low", 3),
    else_=4,
)


def _parse_optional_int(raw: str, field_name: str) -> int | None:
    val = raw.strip()
    if not val:
        return None
    try:
        parsed = int(val)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid integer for '{field_name}'.",
        ) from exc
    if parsed < 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"'{field_name}' must be positive.",
        )
    return parsed


@router.get("/alerts", response_class=HTMLResponse)
def list_alerts(
    request: Request,
    client_id: str = "",
    status_filter: str = "",
    severity: str = "",
    triage_state: str = "",
    assignee_id: str = "",
    sort: str = "severity",
    user: User = Depends(require_html_user),
) -> HTMLResponse:
    if status_filter.strip() not in _ALLOWED_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid status_filter."
        )
    if severity.strip() not in _ALLOWED_SEVERITIES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid severity.")
    if triage_state.strip() not in _ALLOWED_TRIAGE_STATES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid triage_state.")
    if sort not in _ALLOWED_SORTS:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid sort.")

    parsed_client_id = _parse_optional_int(client_id, "client_id")
    parsed_assignee_id = (
        None
        if assignee_id.strip() in ("", "unassigned")
        else _parse_optional_int(assignee_id, "assignee_id")
    )

    templates = request.app.state.templates
    factory = request.app.state.session_factory

    with factory() as session:
        clients = session.scalars(select(Client).order_by(Client.name.asc())).all()
        analysts = session.scalars(select(User).order_by(User.username.asc())).all()
        user_map = {u.id: u.username for u in analysts}

        stmt = (
            select(Alert, Case, Client)
            .join(Case, Case.alert_id == Alert.id)
            .join(Client, Case.client_id == Client.id)
        )

        if parsed_client_id is not None:
            stmt = stmt.where(Case.client_id == parsed_client_id)
        if status_filter.strip():
            stmt = stmt.where(Case.status == status_filter.strip())
        if severity.strip():
            stmt = stmt.where(Alert.severity == severity.strip())
        if triage_state.strip():
            stmt = stmt.where(Case.triage_state == triage_state.strip())
        if assignee_id.strip() == "unassigned":
            stmt = stmt.where(Case.assignee_id.is_(None))
        elif parsed_assignee_id is not None:
            stmt = stmt.where(Case.assignee_id == parsed_assignee_id)

        if sort == "time_asc":
            stmt = stmt.order_by(Alert.window_end.asc(), Alert.id.asc())
        elif sort == "time_desc":
            stmt = stmt.order_by(Alert.window_end.desc(), Alert.id.desc())
        else:
            stmt = stmt.order_by(_SEVERITY_ORDER.asc(), Alert.window_end.desc(), Alert.id.desc())

        all_cases = session.scalars(select(Case)).all()
        all_alerts = session.scalars(select(Alert)).all()
        kpis = {
            "total": len(all_cases),
            "open": sum(1 for c in all_cases if c.status != "closed"),
            "untriaged": sum(1 for c in all_cases if c.triage_state == "untriaged"),
            "high_crit": sum(1 for a in all_alerts if a.severity in ("critical", "high")),
        }

        rows = [
            {
                "alert_id": alert.id,
                "case_id": case.id,
                "rule_id": alert.rule_id,
                "severity": alert.severity,
                "client_name": client.name,
                "entity": alert.entity,
                "window_end": alert.window_end.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "evidence_count": len(alert.evidence_event_ids or []),
                "case_status": case.status,
                "triage_state": case.triage_state,
                "agent_verdict": case.agent_verdict,
                "agent_confidence": (
                    f"{int(round(case.agent_confidence * 100))}%"
                    if case.agent_confidence is not None
                    else "-"
                ),
                "analyst_verdict": case.analyst_verdict,
                "assignee": user_map.get(case.assignee_id, "Unassigned")
                if case.assignee_id
                else "Unassigned",
            }
            for alert, case, client in session.execute(stmt).all()
        ]

    has_filters = any([client_id, status_filter, severity, triage_state, assignee_id])
    return templates.TemplateResponse(
        request=request,
        name="alerts.html",
        context={
            "alerts": rows,
            "clients": clients,
            "analysts": analysts,
            "kpis": kpis,
            "has_filters": has_filters,
            "filters": {
                "client_id": client_id,
                "status_filter": status_filter,
                "severity": severity,
                "triage_state": triage_state,
                "assignee_id": assignee_id,
                "sort": sort,
            },
            "current_user": user,
            "csrf_token": getattr(request.state, "csrf_token", ""),
        },
    )
