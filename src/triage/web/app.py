"""FastAPI application factory with background triage worker lifespan."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from triage.agent.worker import TriageWorker
from triage.config import Settings, get_settings
from triage.db import create_db_engine, create_session_factory
from triage.web.routes.alerts import router as alerts_router

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    engine = create_db_engine(cfg.effective_database_url, echo=cfg.database.echo)
    session_factory = create_session_factory(engine)
    templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))
    templates.env.autoescape = True

    worker = TriageWorker(engine=engine, session_factory=session_factory, settings=cfg)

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

    @app.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse(url="/alerts", status_code=302)

    @app.get("/api/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(alerts_router)
    return app
