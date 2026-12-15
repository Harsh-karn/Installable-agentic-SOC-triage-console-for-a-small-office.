# Architecture — SOC Triage Console

## Overview

SOC Triage Console is an installable, local-first first-pass triage assistant for small-office SOC monitoring. All logs, rules, embeddings/prompts, and inference stay inside the local host or Docker network.

```mermaid
flowchart LR
  Logs["Linux auth/syslog & Windows JSON/XML"] --> Ingest["Ingest & Normalize (offset + line_no)"]
  Ingest --> DB[("PostgreSQL / SQLite")]
  DB --> Rules["Sigma-Style Rule Engine"]
  Rules -->|"Deduplicated Alert + Queued Case"| DB
  DB -->|"Severity-Ordered Queue"| Worker["Single-Thread Triage Worker"]
  Worker --> Loop["Bounded Agent Loop (max_tool_calls, timeouts)"]
  Loop <-->|"Read-Only DB Session + Local TI CSV"| Tools["search_logs / ip_reputation / process_tree / past_cases"]
  Loop <-->|"OpenAI /v1/chat/completions"| LLM["Ollama (Local Open-Weights Model)"]
  Loop -->|"Success: Verified Citations"| DB
  Loop -->|"Failure / Offline: Fallback"| Untriaged["Marked untriaged + Rule Summary"]
  Untriaged --> DB
  DB --> Console["FastAPI + Jinja2 Web Console & Daily Reports"]
```

## Core Design Invariants

1. **Evidence-First Citations:** Every ingested event receives a deterministic `(source_id, line_no)` and unique `event.id`. The agent must cite `event_id` integers; `validate_and_strip_citations()` strips and flags any `event_id` not actually returned by a tool call during that run.
2. **Never Block on the Model:** The deterministic rules engine raises `Alert` and `Case` rows synchronously first. The background `TriageWorker` enriches queued cases asynchronously in severity order (`critical → high → medium → low`). If Ollama is offline, times out, or fails schema validation, `fallback.py` writes a deterministic summary and marks the case `untriaged` so analysts can still work it or click **Retry Triage** later.
3. **Untrusted Log Defense:**
   - Log payloads and alert metadata are wrapped in `<UNTRUSTED_LOG_DATA>...</UNTRUSTED_LOG_DATA>` prompt delimiters.
   - All 4 agent tools (`search_logs`, `ip_reputation`, `process_tree`, `past_cases`) execute inside `readonly_session_scope()` (`PRAGMA query_only = ON` on SQLite, `SET TRANSACTION READ ONLY` on PostgreSQL), with strict `extra="forbid"` Pydantic argument validation and row/character output caps.
   - Web templates enable Jinja2 autoescaping everywhere and enforce strict `script-src 'self'` Content-Security-Policy headers.
4. **Local-Only & Single Config:** `docker-compose.yml` binds `app` strictly to `127.0.0.1:${APP_PORT:-8000}:8000` and publishes zero host ports for `db` or `ollama`. Non-secret settings live in `config.yaml`; secrets live strictly in `.env` / environment variables.

## Container Topology

- **`db`** (`postgres:16-alpine`): Primary persistent store in Docker Compose (SQLite used for tests and no-Docker local dev).
- **`ollama`** (`ollama/ollama:0.5.12`): Local open-weights inference server accessed over internal Docker DNS (`http://ollama:11434/v1`). Optional `docker-compose.gpu.yml` enables NVIDIA GPU acceleration.
- **`init`** (one-shot): Runs `socctl migrate`, `socctl create-admin`, and (when `LOAD_SAMPLE=true`) `socctl ingest --path sample`.
- **`model-init`** (one-shot): Runs `socctl pull-model` asynchronously after `init` so the web console comes up immediately without waiting for the multi-GB model download.
- **`app`** (`python:3.12-slim-bookworm`, non-root user `triage`): Serves FastAPI console routes and runs the background `TriageWorker`.

## Repository Layout

- `src/triage/ingest/`: Linux `auth.log`/`syslog` & Windows flat/nested JSON/XML parsers, normalized schema, and idempotent offset-tracked file loader.
- `src/triage/rules/`: Pydantic YAML rule loader and `single` / `threshold` / `sequence` evaluation engine.
- `src/triage/agent/`: Read-only tools, OpenAI-compatible client, prompts, citation-validating schema, bounded loop, worker queue, and deterministic fallback.
- `src/triage/web/`: Argon2 auth, CSRF/cookie security, filterable queue, case workflow, evidence drawer, trace viewer, health page, upload ingestion, and daily reports.
- `src/triage/reports/`: Client/date HTML + print-CSS report generator.
- `rules/`: 7 Sigma-style YAML detection rules.
- `tools/`: Deterministic 20k-event synthetic generator (`gen_sample.py`) and release packager (`build_release.py`).
- `eval/`: Labeled scenario accuracy harness (`run_eval.py`).
