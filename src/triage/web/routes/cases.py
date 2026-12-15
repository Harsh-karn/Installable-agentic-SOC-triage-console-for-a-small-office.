"""Case detail, trace viewer, and case workflow POST routes (assign, verdict, comment, close)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select

from triage import PROJECT_ROOT
from triage.cases import (
    CLOSE_REASONS,
    VERDICTS,
    CaseWorkflowError,
    accept_agent_verdict,
    add_comment,
    assign_case,
    close_case,
    override_verdict,
    reopen_case,
    request_retry_triage,
)
from triage.db import session_scope
from triage.models import AgentRun, AgentStep, Alert, Case, CaseHistory, Client, Comment, User
from triage.rules.loader import load_rules
from triage.web.auth import require_csrf, require_html_user

router = APIRouter(prefix="/cases")


def _redirect_case(case_id: int) -> RedirectResponse:
    return RedirectResponse(url=f"/cases/{case_id}", status_code=status.HTTP_303_SEE_OTHER)


def _rules_lookup(request: Request) -> dict[str, Any]:
    rules_dir = Path(request.app.state.settings.ingest.rules_dir)
    if not rules_dir.is_absolute():
        rules_dir = PROJECT_ROOT / rules_dir
    return {r.id: r for r in load_rules(rules_dir)}


def _render_case_detail(
    case_id: int,
    request: Request,
    user: User,
    *,
    error_message: str | None = None,
    status_code: int = status.HTTP_200_OK,
) -> HTMLResponse:
    templates = request.app.state.templates
    factory = request.app.state.session_factory
    rules_map = _rules_lookup(request)

    with factory() as session:
        case = session.get(Case, case_id)
        if case is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
        alert = session.get(Alert, case.alert_id)
        client = session.get(Client, case.client_id)
        if alert is None or client is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case data missing.")

        analysts = session.scalars(select(User).order_by(User.username.asc())).all()
        user_map = {u.id: u.username for u in analysts}

        comments = session.scalars(
            select(Comment)
            .where(Comment.case_id == case.id)
            .order_by(Comment.ts.asc(), Comment.id.asc())
        ).all()
        history = session.scalars(
            select(CaseHistory)
            .where(CaseHistory.case_id == case.id)
            .order_by(CaseHistory.ts.desc(), CaseHistory.id.desc())
        ).all()
        runs = session.scalars(
            select(AgentRun)
            .where(AgentRun.case_id == case.id)
            .order_by(AgentRun.started_at.desc(), AgentRun.id.desc())
        ).all()

        rule = rules_map.get(alert.rule_id)
        latest_run = runs[0] if runs else None

        comment_rows = [
            {
                "id": c.id,
                "author": user_map.get(c.user_id, f"user#{c.user_id}"),
                "ts": c.ts.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "body": c.body,
            }
            for c in comments
        ]
        history_rows = [
            {
                "ts": h.ts.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "actor": user_map.get(h.user_id, "system/agent") if h.user_id else "system/agent",
                "action": h.action,
                "field": h.field or "-",
                "old_value": h.old_value if h.old_value is not None else "-",
                "new_value": h.new_value if h.new_value is not None else "-",
                "reason": h.reason or "-",
            }
            for h in history
        ]

    return templates.TemplateResponse(
        request=request,
        name="case_detail.html",
        status_code=status_code,
        context={
            "case": case,
            "alert": alert,
            "client": client,
            "rule_title": rule.title if rule else alert.rule_id,
            "rule_description": rule.description if rule else "",
            "analysts": analysts,
            "assignee_name": user_map.get(case.assignee_id, "Unassigned")
            if case.assignee_id
            else "Unassigned",
            "comments": comment_rows,
            "history": history_rows,
            "latest_run": latest_run,
            "run_count": len(runs),
            "verdicts": VERDICTS,
            "close_reasons": CLOSE_REASONS,
            "error": error_message,
            "current_user": user,
            "csrf_token": getattr(request.state, "csrf_token", ""),
        },
    )


@router.get("/{case_id}", response_class=HTMLResponse)
def case_detail(
    case_id: int,
    request: Request,
    user: User = Depends(require_html_user),
) -> HTMLResponse:
    return _render_case_detail(case_id, request, user)


def _extract_event_ids(obj: Any) -> list[int]:
    """Pull cited event_id numbers out of a tool result JSON so the trace page links to them."""
    ids: list[int] = []
    if isinstance(obj, dict) and isinstance(obj.get("events"), list):
        for ev in obj["events"]:
            if isinstance(ev, dict) and isinstance(ev.get("event_id"), int):
                eid = ev["event_id"]
                if eid not in ids:
                    ids.append(eid)
    return ids


@router.get("/{case_id}/trace", response_class=HTMLResponse)
def case_trace(
    case_id: int,
    request: Request,
    run_id: int | None = None,
    user: User = Depends(require_html_user),
) -> HTMLResponse:
    templates = request.app.state.templates
    factory = request.app.state.session_factory

    with factory() as session:
        case = session.get(Case, case_id)
        if case is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
        alert = session.get(Alert, case.alert_id)
        runs = session.scalars(
            select(AgentRun).where(AgentRun.case_id == case.id).order_by(AgentRun.id.desc())
        ).all()

        selected_run: AgentRun | None = None
        if runs:
            if run_id is not None:
                selected_run = next((r for r in runs if r.id == run_id), None)
            if selected_run is None:
                selected_run = runs[0]

        steps_data: list[dict[str, Any]] = []
        if selected_run is not None:
            steps = session.scalars(
                select(AgentStep)
                .where(AgentStep.run_id == selected_run.id)
                .order_by(AgentStep.idx.asc())
            ).all()
            for st in steps:
                steps_data.append(
                    {
                        "idx": st.idx,
                        "role": st.role,
                        "content": st.content,
                        "tool_name": st.tool_name,
                        "tool_args_json": (
                            json.dumps(st.tool_args, indent=2) if st.tool_args is not None else None
                        ),
                        "tool_result_json": (
                            json.dumps(st.tool_result, indent=2)
                            if st.tool_result is not None
                            else None
                        ),
                        "duration_ms": st.duration_ms,
                        "event_ids": _extract_event_ids(st.tool_result),
                    }
                )

    return templates.TemplateResponse(
        request=request,
        name="trace.html",
        context={
            "case": case,
            "alert": alert,
            "runs": runs,
            "selected_run": selected_run,
            "steps": steps_data,
            "current_user": user,
            "csrf_token": getattr(request.state, "csrf_token", ""),
        },
    )


@router.post("/{case_id}/assign", response_model=None)
def case_assign(
    case_id: int,
    request: Request,
    assignee_id: str = Form(""),
    reason: str = Form(""),
    csrf_token: str = Form(...),
    user: User = Depends(require_html_user),
) -> HTMLResponse | RedirectResponse:
    require_csrf(request, csrf_token)
    raw_assignee = assignee_id.strip()
    parsed_assignee: int | None = None
    if raw_assignee:
        try:
            parsed_assignee = int(raw_assignee)
        except ValueError:
            return _render_case_detail(
                case_id,
                request,
                user,
                error_message="Invalid assignee selection.",
                status_code=status.HTTP_400_BAD_REQUEST,
            )
    try:
        with session_scope(request.app.state.session_factory) as session:
            assign_case(
                session,
                case_id=case_id,
                assignee_id=parsed_assignee,
                actor=user,
                reason=reason or None,
            )
    except CaseWorkflowError as exc:
        return _render_case_detail(
            case_id,
            request,
            user,
            error_message=str(exc),
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    return _redirect_case(case_id)


@router.post("/{case_id}/comment", response_model=None)
def case_comment(
    case_id: int,
    request: Request,
    body: str = Form(...),
    csrf_token: str = Form(...),
    user: User = Depends(require_html_user),
) -> HTMLResponse | RedirectResponse:
    require_csrf(request, csrf_token)
    try:
        with session_scope(request.app.state.session_factory) as session:
            add_comment(session, case_id=case_id, actor=user, body=body)
    except CaseWorkflowError as exc:
        return _render_case_detail(
            case_id,
            request,
            user,
            error_message=str(exc),
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    return _redirect_case(case_id)


@router.post("/{case_id}/accept", response_model=None)
def case_accept(
    case_id: int,
    request: Request,
    note: str = Form(""),
    csrf_token: str = Form(...),
    user: User = Depends(require_html_user),
) -> HTMLResponse | RedirectResponse:
    require_csrf(request, csrf_token)
    try:
        with session_scope(request.app.state.session_factory) as session:
            accept_agent_verdict(session, case_id=case_id, actor=user, note=note or None)
    except CaseWorkflowError as exc:
        return _render_case_detail(
            case_id,
            request,
            user,
            error_message=str(exc),
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    return _redirect_case(case_id)


@router.post("/{case_id}/override", response_model=None)
def case_override(
    case_id: int,
    request: Request,
    verdict: str = Form(...),
    reason: str = Form(...),
    csrf_token: str = Form(...),
    user: User = Depends(require_html_user),
) -> HTMLResponse | RedirectResponse:
    require_csrf(request, csrf_token)
    try:
        with session_scope(request.app.state.session_factory) as session:
            override_verdict(
                session,
                case_id=case_id,
                actor=user,
                verdict=verdict,
                reason=reason,
            )
    except CaseWorkflowError as exc:
        return _render_case_detail(
            case_id,
            request,
            user,
            error_message=str(exc),
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    return _redirect_case(case_id)


@router.post("/{case_id}/close", response_model=None)
def case_close(
    case_id: int,
    request: Request,
    close_reason: str = Form(...),
    close_note: str = Form(...),
    csrf_token: str = Form(...),
    user: User = Depends(require_html_user),
) -> HTMLResponse | RedirectResponse:
    require_csrf(request, csrf_token)
    try:
        with session_scope(request.app.state.session_factory) as session:
            close_case(
                session,
                case_id=case_id,
                actor=user,
                close_reason=close_reason,
                close_note=close_note,
            )
    except CaseWorkflowError as exc:
        return _render_case_detail(
            case_id,
            request,
            user,
            error_message=str(exc),
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    return _redirect_case(case_id)


@router.post("/{case_id}/reopen", response_model=None)
def case_reopen(
    case_id: int,
    request: Request,
    reason: str = Form(""),
    csrf_token: str = Form(...),
    user: User = Depends(require_html_user),
) -> HTMLResponse | RedirectResponse:
    require_csrf(request, csrf_token)
    try:
        with session_scope(request.app.state.session_factory) as session:
            reopen_case(session, case_id=case_id, actor=user, reason=reason)
    except CaseWorkflowError as exc:
        return _render_case_detail(
            case_id,
            request,
            user,
            error_message=str(exc),
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    return _redirect_case(case_id)


@router.post("/{case_id}/retry")
def case_retry(
    case_id: int,
    request: Request,
    csrf_token: str = Form(...),
    user: User = Depends(require_html_user),
) -> RedirectResponse:
    require_csrf(request, csrf_token)
    with session_scope(request.app.state.session_factory) as session:
        ok = request_retry_triage(session, case_id=case_id, actor=user)
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Case not found or currently running.",
        )
    return _redirect_case(case_id)
