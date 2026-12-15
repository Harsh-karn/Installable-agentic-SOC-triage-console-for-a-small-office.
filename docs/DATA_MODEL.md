# Data Model — SOC Triage Console

All tables use portable SQLAlchemy 2 types (`Integer`, `BigInteger`, `String`, `Text`, `Float`, `JSON`, and custom `UTCDateTime`) so the exact same Alembic migrations (`src/triage/migrations/`) run on both **PostgreSQL** (Docker Compose) and **SQLite** (tests & local dev).

```mermaid
erDiagram
  clients ||--o{ sources : owns
  clients ||--o{ cases : scopes
  sources ||--o{ events : produces
  alerts ||--|| cases : opens
  users ||--o{ cases : assigned_to
  cases ||--o{ case_history : logs
  cases ||--o{ comments : has
  cases ||--o{ agent_runs : triaged_by
  agent_runs ||--o{ agent_steps : contains
```

## Tables & Key Constraints

| Table | Purpose | Key Columns & Constraints |
| --- | --- | --- |
| `clients` | Small-office client tenants | `id`, `name` (unique), `timezone` (IANA, e.g. `America/New_York`) |
| `sources` | Tracked log files for idempotent ingestion | `id`, `client_id` (FK), `host`, `type` (`linux_auth`, `linux_syslog`, `windows_json`, `windows_xml`), `path`, `inode`, `byte_offset`, `last_event_at`, `lines_ok`, `lines_failed`. Unique `(client_id, path)` |
| `events` | Normalized Linux & Windows events | `id`, `source_id` (FK), `line_no`, `ts_utc`, `host`, `event_type`, `user`, `src_ip`, `process`, `pid`, `ppid`, `cmdline`, `fields` (JSON), `raw_line`. Unique `(source_id, line_no)` |
| `alerts` | Deduplicated rule detections | `id`, `rule_id`, `severity`, `fingerprint` (unique), `entity`, `window_start`, `window_end`, `evidence_event_ids` (JSON), `status`, `created_at` |
| `cases` | Analyst triage workflow & agent findings | `id`, `alert_id` (unique FK), `client_id` (FK), `status` (`open`, `in_progress`, `closed`), `triage_state` (`queued`, `running`, `triaged`, `untriaged`), `agent_verdict`, `agent_confidence`, `agent_summary`, `timeline` (JSON), `next_steps` (JSON), `analyst_verdict`, `assignee_id` (FK), `close_reason`, `close_note`, `created_at`, `updated_at` |
| `case_history` | Append-only workflow & triage audit trail | `id`, `case_id` (FK), `user_id` (FK nullable), `ts`, `action`, `field`, `old_value`, `new_value`, `reason` |
| `comments` | Analyst investigation notes | `id`, `case_id` (FK), `user_id` (FK), `ts`, `body` |
| `agent_runs` | Per-run LLM execution metadata | `id`, `case_id` (FK), `model`, `status` (`completed`, `failed`), `started_at`, `duration_ms`, `prompt_tokens`, `completion_tokens`, `tool_calls`, `error` |
| `agent_steps` | Full replayable prompts & tool calls | `id`, `run_id` (FK), `idx`, `role`, `content`, `tool_name`, `tool_args` (JSON), `tool_result` (JSON), `duration_ms` |
| `ip_reputation` | Local threat-intel & RFC1918 entries | `id`, `ip_or_cidr` (unique), `category`, `source`, `note` |
| `users` | Console analyst/admin accounts | `id`, `username` (unique), `password_hash` (Argon2), `role`, `created_at` |
| `login_attempts` | Persistent failed-login rate-limit window | `id`, `rate_key`, `attempted_at` (indexed `(rate_key, attempted_at)`) |
