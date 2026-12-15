"""Daily client report page (`/reports/daily`) with optional downloadable standalone HTML."""

from __future__ import annotations

from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import select

from triage.models import Client, User
from triage.reports.daily import (
    build_daily_report,
    render_standalone_report_html,
    resolve_default_report_date,
)
from triage.web.auth import require_html_user

router = APIRouter(prefix="/reports")


@router.get("/daily", response_class=HTMLResponse)
def daily_report_page(
    request: Request,
    client_id: int | None = None,
    report_date: str = "",
    download: int = 0,
    user: User = Depends(require_html_user),
) -> Response:
    templates = request.app.state.templates
    factory = request.app.state.session_factory

    with factory() as session:
        clients = session.scalars(select(Client).order_by(Client.name.asc())).all()
        if not clients:
            return templates.TemplateResponse(
                request=request,
                name="daily_report.html",
                context={
                    "clients": [],
                    "selected_client": None,
                    "report": None,
                    "report_date_str": "",
                    "current_user": user,
                    "csrf_token": getattr(request.state, "csrf_token", ""),
                },
            )

        selected_client = (
            next((c for c in clients if c.id == client_id), None)
            if client_id is not None
            else clients[0]
        )
        if selected_client is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Client not found.")

        if report_date.strip():
            try:
                parsed_date = date.fromisoformat(report_date.strip())
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid date format. Expected YYYY-MM-DD.",
                ) from exc
        else:
            parsed_date = resolve_default_report_date(
                session, selected_client.id, selected_client.timezone
            )

        report = build_daily_report(session, client=selected_client, report_date=parsed_date)

    if download:
        html_doc = render_standalone_report_html(report)
        filename = f"soc-report-{selected_client.name}-{parsed_date.isoformat()}.html"
        return Response(
            content=html_doc,
            media_type="text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    return templates.TemplateResponse(
        request=request,
        name="daily_report.html",
        context={
            "clients": clients,
            "selected_client": selected_client,
            "report": report,
            "report_date_str": parsed_date.isoformat(),
            "current_user": user,
            "csrf_token": getattr(request.state, "csrf_token", ""),
        },
    )
