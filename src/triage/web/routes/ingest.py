"""Log upload page (`/ingest`) with filename, extension, timezone, and 10 MB size checks."""

from __future__ import annotations

import re
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import HTMLResponse
from sqlalchemy import select

from triage import PROJECT_ROOT
from triage.db import session_scope
from triage.ingest.watcher import ingest_file
from triage.models import Client, Source, User
from triage.rules.engine import evaluate_rules
from triage.web.auth import require_csrf, require_html_user

router = APIRouter()

_CLIENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_ALLOWED_TYPES = ("linux_auth", "linux_syslog", "windows_json", "windows_xml")
_ALLOWED_EXTENSIONS = {".log", ".txt", ".jsonl", ".json", ".xml"}
_ALLOWED_EXACT_NAMES = {"auth.log", "syslog"}
_MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB


def _uploads_root(request: Request) -> Path:
    reports_dir = Path(request.app.state.settings.reports.output_dir)
    if not reports_dir.is_absolute():
        reports_dir = PROJECT_ROOT / reports_dir
    root = reports_dir.parent / "uploads"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _sanitize_filename(raw_name: str | None) -> str:
    """Reject path traversal ('..', slashes, null bytes) and allow only log/text/json/xml files."""
    if not raw_name or "\x00" in raw_name:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid filename.")
    if "/" in raw_name or "\\" in raw_name or ".." in raw_name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Path separators or traversal sequences are not allowed in filename.",
        )
    name = Path(raw_name).name.strip()
    if not name or name.startswith("."):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid filename.")
    ext = Path(name).suffix.lower()
    if ext not in _ALLOWED_EXTENSIONS and name.lower() not in _ALLOWED_EXACT_NAMES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Unsupported file type '{ext or name}'. Allowed: .log, .jsonl, .json, .xml, .txt"
            ),
        )
    return name


@router.get("/ingest", response_class=HTMLResponse)
def ingest_page(request: Request, user: User = Depends(require_html_user)) -> HTMLResponse:
    templates = request.app.state.templates
    factory = request.app.state.session_factory
    with factory() as session:
        clients = session.scalars(select(Client).order_by(Client.name.asc())).all()
    return templates.TemplateResponse(
        request=request,
        name="ingest.html",
        context={
            "clients": clients,
            "allowed_types": _ALLOWED_TYPES,
            "result": None,
            "error": None,
            "current_user": user,
            "csrf_token": getattr(request.state, "csrf_token", ""),
        },
    )


@router.post("/ingest", response_class=HTMLResponse)
async def upload_log_file(
    request: Request,
    client_name: str = Form(...),
    timezone: str = Form("UTC"),
    host: str = Form(...),
    source_type: str = Form(...),
    csrf_token: str = Form(...),
    logfile: UploadFile = File(...),
    user: User = Depends(require_html_user),
) -> HTMLResponse:
    require_csrf(request, csrf_token)

    clean_client = client_name.strip()
    clean_host = host.strip()
    clean_tz = timezone.strip() or "UTC"
    clean_type = source_type.strip()

    if not _CLIENT_RE.match(clean_client):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Client name must be 1-64 alphanumeric, dash, or underscore characters.",
        )
    if not _HOST_RE.match(clean_host):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Host must be 1-128 alphanumeric, dot, dash, or underscore characters.",
        )
    if clean_type not in _ALLOWED_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid source_type. Must be one of {_ALLOWED_TYPES}.",
        )
    try:
        ZoneInfo(clean_tz)
    except ZoneInfoNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown IANA timezone '{clean_tz}'.",
        ) from exc

    safe_name = _sanitize_filename(logfile.filename)

    # Read bounded payload to avoid unbounded memory consumption
    chunks: list[bytes] = []
    total_bytes = 0
    while True:
        chunk = await logfile.read(65536)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > _MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Uploaded file exceeds 10 MB limit.",
            )
        chunks.append(chunk)

    if total_bytes == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded log file is empty.",
        )

    # Resolve full path and double-check it stays inside uploads/<client>/ before writing.
    uploads_root = _uploads_root(request).resolve()
    dest_dir = (uploads_root / clean_client).resolve()
    if not dest_dir.is_relative_to(uploads_root):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid upload path.")
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_file = (dest_dir / safe_name).resolve()
    if not dest_file.is_relative_to(dest_dir):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid upload path.")

    dest_file.write_bytes(b"".join(chunks))

    try:
        rel_path = dest_file.relative_to(PROJECT_ROOT.resolve()).as_posix()
    except ValueError:
        rel_path = dest_file.as_posix()

    cfg = request.app.state.settings
    rules_dir = Path(cfg.ingest.rules_dir)
    if not rules_dir.is_absolute():
        rules_dir = PROJECT_ROOT / rules_dir

    with session_scope(request.app.state.session_factory) as session:
        client = session.scalar(select(Client).where(Client.name == clean_client))
        if client is None:
            client = Client(name=clean_client, timezone=clean_tz)
            session.add(client)
            session.flush()

        source = session.scalar(
            select(Source).where(Source.client_id == client.id, Source.path == rel_path)
        )
        if source is None:
            source = Source(
                client_id=client.id,
                host=clean_host,
                type=clean_type,
                path=rel_path,
            )
            session.add(source)
            session.flush()

        ingest_res = ingest_file(session, source, default_year=cfg.ingest.default_year)
        rule_res = evaluate_rules(session, rules_dir)
        clients = session.scalars(select(Client).order_by(Client.name.asc())).all()

    return request.app.state.templates.TemplateResponse(
        request=request,
        name="ingest.html",
        context={
            "clients": clients,
            "allowed_types": _ALLOWED_TYPES,
            "result": {
                "filename": safe_name,
                "client": clean_client,
                "host": clean_host,
                "lines_added": ingest_res.lines_added,
                "lines_failed": ingest_res.lines_failed,
                "alerts_created": rule_res.alerts_created,
            },
            "error": None,
            "current_user": user,
            "csrf_token": getattr(request.state, "csrf_token", ""),
        },
    )
