"""Alert queue web route."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import select

from triage.models import Alert, Case, Client, User
from triage.web.auth import require_html_user

router = APIRouter()


@router.get("/alerts", response_class=HTMLResponse)
def list_alerts(request: Request, user: User = Depends(require_html_user)) -> HTMLResponse:
    templates = request.app.state.templates
    factory = request.app.state.session_factory

    with factory() as session:
        stmt = (
            select(Alert, Case, Client)
            .outerjoin(Case, Case.alert_id == Alert.id)
            .outerjoin(Client, Case.client_id == Client.id)
            .order_by(Alert.window_end.desc(), Alert.id.desc())
        )
        rows = [
            {
                "alert_id": alert.id,
                "rule_id": alert.rule_id,
                "severity": alert.severity,
                "client_name": client.name if client else "unknown",
                "entity": alert.entity,
                "window_start": alert.window_start.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "window_end": alert.window_end.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "evidence_count": len(alert.evidence_event_ids or []),
                "case_id": case.id if case else None,
                "case_status": case.status if case else "-",
                "triage_state": case.triage_state if case else "-",
            }
            for alert, case, client in session.execute(stmt).all()
        ]

    return templates.TemplateResponse(
        request=request,
        name="alerts.html",
        context={
            "alerts": rows,
            "current_user": user,
            "csrf_token": getattr(request.state, "csrf_token", ""),
        },
    )
