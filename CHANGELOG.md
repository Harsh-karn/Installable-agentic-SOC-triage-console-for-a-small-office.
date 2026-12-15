# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-12-15

### Added
- **Data Model & Migrations:** Portable SQLAlchemy 2 schema (`clients`, `sources`, `events`, `alerts`, `cases`, `case_history`, `comments`, `agent_runs`, `agent_steps`, `ip_reputation`, `users`) with Alembic `0001_initial_schema` supporting PostgreSQL and SQLite.
- **Synthetic Dataset & Ground Truth:** Deterministic 20,059-event generator (`tools/gen_sample.py`) across 2 clients, 6 hosts, 7 days, and 12 labeled scenarios (`S01`–`S12`) in `sample/`.
- **Log Ingestion & Detection Rules:** Linux (`auth.log`, `syslog` with year rollover & client timezone conversion) and Windows (`4624`, `4625`, `4688`, `4720`, `4732`, `1102` in flat JSON, nested JSON, and single/multi-line XML) parsers with idempotent offset tracking, plus 7 Sigma-style YAML rules (`rules/*.yml`).
- **Triage Agent & Fallback:** 4 DB-enforced read-only tools (`search_logs`, `ip_reputation`, `process_tree`, `past_cases`), OpenAI-compatible client (`llm.py`), `<UNTRUSTED_LOG_DATA>` prompt delimiters, bounded tool loop with server-side citation verification, trace persistence, severity-ordered background worker, and deterministic `untriaged` fallback.
- **Analyst Web Console & Reports:** Argon2 auth, signed `HttpOnly`/`SameSite` sessions, CSRF protection, strict CSP headers, filterable/sortable `/alerts` queue, `/cases/{id}` workflow & audit history, slide-over `/evidence/{id}` context viewer, `/cases/{id}/trace`, `/ingest` validated log upload, `/health` diagnostics, and printable `/reports/daily` + `socctl report`.
- **Packaging, Evaluation & Docs:** Multi-stage non-root `Dockerfile`, `docker-compose.yml` + `docker-compose.gpu.yml`, `install.sh` / `install.ps1`, `eval/run_eval.py`, `tools/build_release.py`, `docs/ARCHITECTURE.md`, `docs/DATA_MODEL.md`, `docs/SPEC.md`, `docs/ACCURACY.md`, and complete `README.md`.
