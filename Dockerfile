# syntax=docker/dockerfile:1

FROM python:3.12-slim-bookworm AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

WORKDIR /app

RUN pip install --no-cache-dir "uv==0.5.14"

COPY pyproject.toml uv.lock README.md VERSION ./
COPY src ./src

RUN uv sync --frozen --no-dev

FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH"

RUN groupadd --system triage \
    && useradd --system --gid triage --home-dir /app --shell /sbin/nologin triage

WORKDIR /app

COPY --from=builder /app/.venv /app/.venv
COPY --chown=triage:triage alembic.ini config.example.yaml VERSION README.md ./
COPY --chown=triage:triage src ./src
COPY --chown=triage:triage rules ./rules
COPY --chown=triage:triage sample ./sample

RUN mkdir -p /app/data/reports && chown -R triage:triage /app/data

USER triage

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/healthz', timeout=3)"]

CMD ["uvicorn", "triage.web.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
