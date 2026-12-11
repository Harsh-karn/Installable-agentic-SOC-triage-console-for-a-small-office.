"""Case workflow mutation routes (Phase 3.1 backend endpoints)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import RedirectResponse

from triage.cases import (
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
from triage.models import User
from triage.web.auth import require_csrf, require_html_user

router = APIRouter(prefix="/cases")


def _redirect_case(case_id: int) -> RedirectResponse:
    return RedirectResponse(url=f"/cases/{case_id}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/{case_id}/assign")
def case_assign(
    case_id: int,
    request: Request,
    assignee_id: str = Form(""),
    reason: str = Form(""),
    csrf_token: str = Form(...),
    user: User = Depends(require_html_user),
) -> RedirectResponse:
    require_csrf(request, csrf_token)
    parsed_assignee = int(assignee_id) if assignee_id.strip() else None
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
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return _redirect_case(case_id)


@router.post("/{case_id}/comment")
def case_comment(
    case_id: int,
    request: Request,
    body: str = Form(...),
    csrf_token: str = Form(...),
    user: User = Depends(require_html_user),
) -> RedirectResponse:
    require_csrf(request, csrf_token)
    try:
        with session_scope(request.app.state.session_factory) as session:
            add_comment(session, case_id=case_id, actor=user, body=body)
    except CaseWorkflowError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return _redirect_case(case_id)


@router.post("/{case_id}/accept")
def case_accept(
    case_id: int,
    request: Request,
    note: str = Form(""),
    csrf_token: str = Form(...),
    user: User = Depends(require_html_user),
) -> RedirectResponse:
    require_csrf(request, csrf_token)
    try:
        with session_scope(request.app.state.session_factory) as session:
            accept_agent_verdict(session, case_id=case_id, actor=user, note=note or None)
    except CaseWorkflowError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return _redirect_case(case_id)


@router.post("/{case_id}/override")
def case_override(
    case_id: int,
    request: Request,
    verdict: str = Form(...),
    reason: str = Form(...),
    csrf_token: str = Form(...),
    user: User = Depends(require_html_user),
) -> RedirectResponse:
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
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return _redirect_case(case_id)


@router.post("/{case_id}/close")
def case_close(
    case_id: int,
    request: Request,
    close_reason: str = Form(...),
    close_note: str = Form(...),
    csrf_token: str = Form(...),
    user: User = Depends(require_html_user),
) -> RedirectResponse:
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
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return _redirect_case(case_id)


@router.post("/{case_id}/reopen")
def case_reopen(
    case_id: int,
    request: Request,
    reason: str = Form(""),
    csrf_token: str = Form(...),
    user: User = Depends(require_html_user),
) -> RedirectResponse:
    require_csrf(request, csrf_token)
    try:
        with session_scope(request.app.state.session_factory) as session:
            reopen_case(session, case_id=case_id, actor=user, reason=reason)
    except CaseWorkflowError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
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
