"""Login and logout web routes."""

from __future__ import annotations

from fastapi import APIRouter, Form, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from triage.web.auth import (
    authenticate_user,
    clear_session_cookie,
    create_session_token,
    get_optional_user,
    safe_next_url,
    set_session_cookie,
)

router = APIRouter()


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, next: str = "/alerts") -> Response:
    if get_optional_user(request) is not None:
        return RedirectResponse(url=safe_next_url(next), status_code=status.HTTP_303_SEE_OTHER)

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "next_url": safe_next_url(next),
            "error": None,
            "username": "",
        },
    )


@router.post("/login", response_model=None)
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    next_url: str = Form("/alerts"),
) -> Response:
    templates = request.app.state.templates
    settings = request.app.state.settings
    factory = request.app.state.session_factory
    limiter = request.app.state.login_limiter

    client_host = request.client.host if request.client else "unknown"
    rate_key = f"{client_host}:{username.strip().lower()}"
    target = safe_next_url(next_url)

    if limiter.is_blocked(rate_key):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            context={
                "next_url": target,
                "error": "Too many failed login attempts. Please wait a few minutes and try again.",
                "username": username,
            },
        )

    with factory() as session:
        user = authenticate_user(session, username, password)
        if user is not None:
            session.commit()

    if user is None:
        limiter.record_failure(rate_key)
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            status_code=status.HTTP_401_UNAUTHORIZED,
            context={
                "next_url": target,
                "error": "Invalid username or password.",
                "username": username,
            },
        )

    limiter.reset(rate_key)
    token = create_session_token(settings, user)
    resp = RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(resp, settings, token)
    return resp


@router.post("/logout")
def logout_submit() -> RedirectResponse:
    resp = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    clear_session_cookie(resp)
    return resp
