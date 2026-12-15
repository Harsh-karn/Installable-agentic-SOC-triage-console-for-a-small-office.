"""FastAPI web server setup: attaches DB, templates, security headers, and triage worker."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, Request, status
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from triage.agent.worker import TriageWorker
from triage.config import Settings, get_settings
from triage.db import create_db_engine, create_session_factory
from triage.web.auth import AuthRedirect, LoginRateLimiter
from triage.web.routes.alerts import router as alerts_router
from triage.web.routes.auth import router as auth_router
from triage.web.routes.cases import router as cases_router
from triage.web.routes.evidence import router as evidence_router
from triage.web.routes.health import router as health_router
from triage.web.routes.ingest import router as ingest_router
from triage.web.routes.reports import router as reports_router

_WEB_DIR = Path(__file__).resolve().parent
_TEMPLATES_DIR = _WEB_DIR / "templates"
_STATIC_DIR = _WEB_DIR / "static"


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    engine = create_db_engine(cfg.effective_database_url, echo=cfg.database.echo)
    session_factory = create_session_factory(engine)
    templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))
    templates.env.autoescape = True

    worker = TriageWorker(engine=engine, session_factory=session_factory, settings=cfg)

    # Start the single-threaded triage worker on startup and stop it cleanly on shutdown.
    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if cfg.agent.worker_enabled:
            worker.start()
        try:
            yield
        finally:
            worker.stop()
            engine.dispose()

    app = FastAPI(title="SOC Triage Console", version="0.1.0", lifespan=lifespan)
    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.templates = templates
    app.state.worker = worker
    app.state.login_limiter = LoginRateLimiter(session_factory=session_factory)

    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    # Add standard browser security headers (nosniff, clickjacking block, strict CSP).
    @app.middleware("http")
    async def _security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; frame-ancestors 'none'",
        )
        return response

    @app.exception_handler(AuthRedirect)
    async def _handle_auth_redirect(_request: Request, exc: AuthRedirect) -> RedirectResponse:
        target = quote(exc.next_url, safe="/?=&")
        return RedirectResponse(
            url=f"/login?next={target}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @app.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse(url="/alerts", status_code=status.HTTP_302_FOUND)

    @app.get("/api/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(auth_router)
    app.include_router(alerts_router)
    app.include_router(cases_router)
    app.include_router(evidence_router)
    app.include_router(health_router)
    app.include_router(ingest_router)
    app.include_router(reports_router)
    return app
