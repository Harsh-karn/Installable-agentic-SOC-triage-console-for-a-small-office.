# SOC Triage Console

An installable, local-first agentic SOC triage console for small offices. It ingests Linux (`auth.log`, `syslog`) and Windows Security logs (JSON / XML), detects suspicious activity using Sigma-style YAML rules, investigates each alert with a bounded local open-weights LLM using read-only tools, and lets analysts verify cited raw log lines, override verdicts, track full audit history, and generate daily client reports.

- **Architecture:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Data Model:** [docs/DATA_MODEL.md](docs/DATA_MODEL.md)
- **Specification:** [docs/SPEC.md](docs/SPEC.md)
- **Accuracy Report:** [docs/ACCURACY.md](docs/ACCURACY.md)

---

## Requirements

### Docker Install (Recommended)
- **Docker** and **Docker Compose v2** (`docker compose version`)
- **Memory:** At least **6–8 GB RAM** allocated to Docker Desktop / VM for smooth CPU inference with `qwen2.5:3b` (~2 GB model weights) alongside PostgreSQL and the web app *(see Troubleshooting if running on a 4 GB Docker VM)*
- **Disk:** ~5 GB free (Docker images + Ollama model weights)
- **Optional GPU:** NVIDIA Container Toolkit for 7B–8B models (`--gpu`)

### Local No-Docker Dev / Test Mode
- **Python 3.12+** and [`uv`](https://docs.astral.sh/uv/) (or `pip`)
- Optional local Ollama or LM Studio exposing `/v1/chat/completions`

---

## Quick Install (Under 15 Minutes)

### Linux / macOS
```bash
./install.sh
```
Optional flags:
- `./install.sh --gpu` — enable NVIDIA GPU reservation via `docker-compose.gpu.yml`
- `./install.sh --no-sample` — skip loading the 20,059-event synthetic sample dataset

### Windows (PowerShell)
```powershell
.\install.ps1
```
Optional flags: `.\install.ps1 -Gpu`, `.\install.ps1 -NoSample`

### What the Installer Does
1. Checks that `docker` and `docker compose` are available.
2. Copies `config.example.yaml` to `config.yaml` (if missing).
3. Generates `.env` with random `POSTGRES_PASSWORD`, `SESSION_SECRET`, and `ADMIN_PASSWORD` (if missing).
4. Starts `db` (PostgreSQL 16), `ollama`, one-shot `init` (`socctl migrate && socctl create-admin && socctl ingest --path sample`), `app` (bound strictly to `127.0.0.1:8000`), and `model-init` (`socctl pull-model`).
5. Waits for `http://127.0.0.1:8000/api/healthz` and prints the console URL and one-time generated admin password.

> **Note on Model Download Time:** `qwen2.5:3b` (~1.9–2.0 GB) typically takes 2–8 minutes depending on your internet speed. Because the rules engine and web console do not block on Ollama, **you can log in and browse alerts immediately** while `model-init` downloads the model in the background. Track progress anytime with:
> ```bash
> docker compose logs -f model-init
> ```

---

## First Login & Daily Analyst Workflow

1. Open **http://127.0.0.1:8000** in your browser and sign in with the `admin` credentials printed by the installer (also saved in `.env`).
2. **Queue (`/alerts`):** Filter cases by client, status (`open`, `in_progress`, `closed`), severity (`critical`, `high`, `medium`, `low`), triage state (`queued`, `running`, `triaged`, `untriaged`), or assignee, and sort by severity or time.
3. **Case Detail (`/cases/{id}`):**
   - Review the agent's suggested verdict (`malicious`, `suspicious`, `benign`), confidence, summary, next steps, and timeline.
   - Click any **`Event #ID`** chip to open the **Evidence Viewer** slide-over drawer showing the exact raw log line highlighted with `±5` surrounding lines from the same source.
   - **Accept** the agent verdict, **Override** it (written reason required), **Assign** an analyst, post **Comments**, or **Close** with a reason enum + closing note. Every change is logged in the **Audit History** tab (`case_history`).
   - If Ollama was offline during triage, the case displays an **Untriaged (Fallback Active)** banner with a deterministic rule summary and a **Retry Triage** button.
4. **Agent Trace (`/cases/{id}/trace`):** Inspect system/user prompts, every tool call (`search_logs`, `ip_reputation`, `process_tree`, `past_cases`), tool arguments/results, latency, and token totals.
5. **Health (`/health`):** Verify database latency, Ollama reachability/model status, queue depth, and per-source ingestion counts (`lines_ok`, `lines_failed`, lag).
6. **Daily Report (`/reports/daily`):** Select a client and date to view alerts by severity, cases by verdict, open/closed counts, top source IPs/hosts, analyst overrides, and open items needing attention. Click **Print / Save PDF** or **Download HTML**, or run via CLI:
   ```bash
   docker compose exec app socctl report --date 2026-12-02 --client acme_dental
   ```

---

## Loading Your Own Logs

### Option A: Web Upload (`/ingest`)
1. Click **Upload Logs** in the top navigation bar.
2. Enter the `Client Name` (e.g. `acme_dental`), `Host`, IANA `Timezone` (e.g. `America/New_York`), and `Log Format`.
3. Upload a `.log`, `.txt`, `.jsonl`, `.json`, or `.xml` file (max 10 MB). The console validates, parses, and immediately evaluates all rules in `rules/`.

### Option B: CLI Directory Ingestion
Place client folders under a directory (with optional `clients.json` and `ip_reputation.csv`):
```text
my_logs/
  clients.json          # optional: {"my_client": {"timezone": "UTC", "sources": [...]}}
  my_client/
    auth.log
    syslog
    security.jsonl      # or security.xml
```
Then run:
```bash
socctl ingest --path my_logs
```

### Supported Log Formats
- **Linux `auth.log` / `syslog`:** Standard RFC 3164 syslog timestamps (`MMM DD HH:MM:SS`, missing-year rollover handled automatically and converted from client timezone to UTC). Extracts SSH failures/successes, `sudo`, and `CRON`. Other valid lines are stored as `unknown`; corrupt lines increment `lines_failed`.
- **Windows Security JSON (`windows_json`):** Both **flat JSON** (`EventID`, `TimeCreated`, `Computer`, ...) and **nested `Event.System / EventData` JSON** (dict or `@Name`/`#text` list) for Event IDs `4624`, `4625`, `4688`, `4720`, `4732`, and `1102`.
- **Windows Security XML (`windows_xml`):** Single-line `<Event>` or multi-line `<Events><Event>...</Event></Events>` exports for the same Event IDs.

---

## Configuration

- **Application settings (`config.yaml`):** Created from [config.example.yaml](config.example.yaml). Controls host/port, SQLite fallback path, LLM `base_url`, `model`, timeouts, `max_tool_calls`, default syslog year, evidence context lines, worker polling, and report output dir.
- **Secrets (`.env`):** Created from [.env.example](.env.example). Holds `POSTGRES_PASSWORD`, `DATABASE_URL`, `SESSION_SECRET`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, and optional `LLM_BASE_URL` / `LLM_MODEL` / `LLM_API_KEY`. Never commit `.env`.

---

## Local Development (Without Docker)

```bash
uv sync --extra dev
cp config.example.yaml config.yaml
# Optional: set LLM_BASE_URL=http://127.0.0.1:11434/v1 if running Ollama/LM Studio locally

.venv/Scripts/python.exe -m alembic upgrade head      # Linux/macOS: .venv/bin/python
.venv/Scripts/socctl.exe create-user --username admin --password change_me_now --role admin
.venv/Scripts/socctl.exe ingest --path sample
.venv/Scripts/python.exe -m uvicorn triage.web.app:create_app --factory --host 127.0.0.1 --port 8000
```

### Tests, Linting & Evaluation
```bash
.venv/Scripts/python.exe -m ruff check src tests eval tools
.venv/Scripts/python.exe -m pytest -v
.venv/Scripts/python.exe eval/run_eval.py --runs 3 --base-url http://127.0.0.1:11434/v1
```

---

## Troubleshooting

- **Port `8000` already in use:** Set `APP_PORT=8080` in `.env` and re-run `docker compose up -d`.
- **Docker daemon not running:** Start Docker Desktop (Windows/macOS) or `sudo systemctl start docker` (Linux) before running the installer.
- **Ollama OOM or slow CPU inference:** Ensure Docker Desktop has at least **6 GB RAM** assigned for `qwen2.5:3b` (on ~4 GB VMs, consider setting `LLM_MODEL=qwen2.5:1.5b` in `.env` and pulling it via `docker compose run --rm model-init`). While Ollama is offline or busy, cases automatically receive a deterministic `untriaged` fallback summary and can be retried once ready.
- **Cases stuck in `untriaged`:** Check `/health` or run `docker compose logs -f model-init` to verify the model finished downloading, then click **Retry Triage** on the case page (or run `socctl triage --case-id <ID>`).

---

## Uninstall

Stop containers and remove volumes/generated local files:
```bash
docker compose down -v --rmi local
rm -f .env config.yaml
```

---

## Known Limitations & Out of Scope

- **No automated response actions:** By design, the console proposes verdicts and next steps for human analysts; it never blocks IPs or kills processes.
- **Linux process trees:** Linux `auth.log`/`syslog` lines do not include full `pid`/`ppid` process creation trees like Windows Event ID `4688`; `process_tree` explicitly reports this limitation on Linux hosts.
- **In-memory login rate limiter:** Failed-login throttling (`429` after 10 failures) lives in process memory and resets on app restart.
- **Accuracy baseline note:** Rule recall (`12/12 = 100%`) and fake-LLM pipeline metrics are verified in tests; live Ollama verdict numbers in [docs/ACCURACY.md](docs/ACCURACY.md) are marked pending until executed on a host with Docker + Ollama running.
