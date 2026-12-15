"""Evidence viewer route (`/evidence/{event_id}`) showing a cited line and +/-N lines."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse
from sqlalchemy import select

from triage.models import Client, Event, Source, User
from triage.web.auth import require_html_user

router = APIRouter()


@router.get("/evidence/{event_id}", response_class=HTMLResponse)
def view_evidence(
    event_id: int,
    request: Request,
    context: int | None = Query(default=None, ge=1, le=25),
    full: int = Query(default=0),
    user: User = Depends(require_html_user),
) -> HTMLResponse:
    templates = request.app.state.templates
    factory = request.app.state.session_factory
    ctx_lines = context or int(request.app.state.settings.ingest.evidence_context_lines)

    with factory() as session:
        target = session.get(Event, event_id)
        if target is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found.")
        source = session.get(Source, target.source_id)
        client = session.get(Client, source.client_id) if source else None

        min_line = max(1, target.line_no - ctx_lines)
        max_line = target.line_no + ctx_lines
        surrounding = session.scalars(
            select(Event)
            .where(
                Event.source_id == target.source_id,
                Event.line_no >= min_line,
                Event.line_no <= max_line,
            )
            .order_by(Event.line_no.asc())
        ).all()

    ctx = {
        "target": target,
        "source": source,
        "client": client,
        "context_lines": [
            {
                "event_id": ev.id,
                "line_no": ev.line_no,
                "raw_line": ev.raw_line,
                "is_target": ev.id == target.id,
            }
            for ev in surrounding
        ],
        "current_user": user,
        "csrf_token": getattr(request.state, "csrf_token", ""),
    }

    is_fetch = request.headers.get("X-Requested-With") == "fetch" and not full
    template_name = "partials/evidence_drawer.html" if is_fetch else "evidence_page.html"
    return templates.TemplateResponse(request=request, name=template_name, context=ctx)
