"""System health web route."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from triage.health import collect_health_status
from triage.models import User
from triage.web.auth import require_html_user

router = APIRouter()


@router.get("/health", response_class=HTMLResponse)
def health_page(request: Request, user: User = Depends(require_html_user)) -> HTMLResponse:
    templates = request.app.state.templates
    factory = request.app.state.session_factory
    settings = request.app.state.settings

    with factory() as session:
        report = collect_health_status(session, settings)

    return templates.TemplateResponse(
        request=request,
        name="health.html",
        context={
            "report": report,
            "current_user": user,
            "csrf_token": getattr(request.state, "csrf_token", ""),
        },
    )
