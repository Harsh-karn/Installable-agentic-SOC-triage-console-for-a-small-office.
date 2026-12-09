# SOC Triage Console — Phase 1.0 Specification

**Version:** `0.1.0`  
**Target Runtime:** Docker Compose (`app`, `db`, `ollama`, one-shot `init`) + local SQLite dev/test mode  
**Backend / UI:** Python 3.12+ (FastAPI + SQLAlchemy 2 + Pydantic) / Jinja2 + HTMX + minimal vanilla JS  
**Default LLM Profile:** CPU-friendly 3B–4B tool-calling open-weights model via Ollama OpenAI-compatible `/v1/chat/completions` (optional NVIDIA `gpu` profile for 7B–8B class models).

---

## 1. Architecture Invariants

1. **Evidence-First Citations:** Every ingested event receives a stable `id` plus `(source_id, line_no)`. Agent output citations must reference returned event IDs; the server strips and flags any cited `event_id` not seen in that run's tool results.
2. **Never Block on the Model:** The deterministic rules engine creates `alerts` and `cases` first. The agent worker enriches cases asynchronously (`queued -> running -> triaged | untriaged`). If the LLM fails, times out, or produces invalid output, a deterministic fallback summary is stored and the case is marked `untriaged`.
3. **Logs Are Untrusted Input:** Log strings are delimited in LLM prompts, agent tools execute strictly against read-only DB sessions, all templates use Jinja2 autoescaping, and all inputs are validated via Pydantic.
4. **Local-Only & Single Config:** Bind web UI to `127.0.0.1` by default, keep DB/Ollama ports unpublished, read settings from one `config.yaml`, and load secrets strictly from `.env`.
5. **Out of Scope:** Automated response actions (IP blocking, process termination), real client logs, or full SIEM replacement.

---

## 2. Verdict Taxonomy & Case Workflow

| Field | Allowed Values | Notes |
| --- | --- | --- |
| **Agent / Analyst Verdict** | `malicious`, `suspicious`, `benign`, `untriaged` | `untriaged` is reserved for cases where automated triage could not complete (e.g., LLM offline/timeout). |
| **Case Status** | `open`, `in_progress`, `closed` | Analyst workflow lifecycle. |
| **Triage State** | `queued`, `running`, `triaged`, `untriaged` | Background worker execution state. |
| **Close Reason** | `true_positive_contained`, `benign_positive`, `false_positive`, `duplicate`, `escalated_to_client` | Required alongside `close_note` when closing a case. |

Every analyst mutation (assign, verdict accept/override with mandatory reason, status change, close) writes an append-only row to `case_history`.

---

## 3. Detection Rules (`rules/*.yml`)

| # | Rule ID | Target Logs | Severity | Detection Logic Summary |
| --- | --- | --- | --- | --- |
| 1 | `ssh_bruteforce_then_success` | Linux `auth.log` | `high` | `>= 5` failed SSH logins from same `src_ip` within 10 min followed by `ssh_login_success` within 15 min. |
| 2 | `rdp_bruteforce_then_success` | Windows Security (`4625`, `4624`) | `high` | `>= 5` failed logons (`4625`) from same `src_ip` within 10 min followed by RDP logon (`4624` LogonType `10`) within 15 min. |
| 3 | `new_local_admin` | Windows Security (`4720`, `4732`) | `critical` | Account created (`4720`) and added to privileged local group (`4732`, e.g. `Administrators`) within 10 min. |
| 4 | `suspicious_powershell` | Windows Security (`4688`) | `high` | `powershell.exe` / `pwsh.exe` launched with encoded command (`-enc`/`-EncodedCommand`), download cradle (`IEX`/`DownloadString`/`Invoke-WebRequest`), or suspicious parent (`winword.exe`, `excel.exe`, `outlook.exe`). |
| 5 | `audit_log_cleared` | Windows Security (`1102`) | `critical` | Security audit log cleared event (`1102`). |
| 6 | `failed_login_spike` | Linux `auth.log` / Windows `4625` | `medium` | `>= 25` failed logins from a single `src_ip` within 10 min without a subsequent success (scanner / brute-force noise). |
| 7 | `unusual_sudo_root` | Linux `auth.log` | `medium` | `sudo` session to `root` executed by a non-admin account or outside business hours / suspicious command pattern. |

---

## 4. Synthetic Dataset & 12 Labeled Scenarios (`sample/`)

**Topology:** 2 simulated clients (`acme_dental`, `northstar_legal`), 6 hosts (Linux servers + Windows workstations), 7-day timeline, ~20,000 events across `auth.log`, `syslog`, and `security.jsonl`. Ground truth is stored in `sample/labels.json` (never read by the application).

### Exact 12-Scenario Registry (`S01`–`S12`)

| ID | Label (`ground_truth`) | Category | Client | Primary Rule |
| --- | --- | --- | --- | --- |
| `S01` | `malicious` | SSH brute force + success (known-bad IP) | `acme_dental` | `ssh_bruteforce_then_success` |
| `S02` | `malicious` | SSH brute force + success (credential stuffing IP) | `northstar_legal` | `ssh_bruteforce_then_success` |
| `S03` | `malicious` | RDP brute force (`4625`) + Type 10 logon (`4624`) | `acme_dental` | `rdp_bruteforce_then_success` |
| `S04` | `malicious` | 3 AM local admin creation by non-IT user (`4720`+`4732`) | `northstar_legal` | `new_local_admin` |
| `S05` | `malicious` | `winword.exe` -> encoded PowerShell download cradle (`4688`) | `acme_dental` | `suspicious_powershell` |
| `S06` | `malicious` | Security audit log cleared (`1102`) | `northstar_legal` | `audit_log_cleared` |
| `S07` | `suspicious` | Non-IT user `sudo` to `root` shell at night | `northstar_legal` | `unusual_sudo_root` |
| `S08` | `benign` | Employee mistypes SSH password 5x then succeeds from office LAN IP | `acme_dental` | `ssh_bruteforce_then_success` (look-alike) |
| `S09` | `benign` | IT admin creates user & adds to Administrators at 10:15 AM from admin workstation | `northstar_legal` | `new_local_admin` (look-alike) |
| `S10` | `benign` | IT admin runs signed maintenance PowerShell script (`Get-Service`) from `explorer.exe` | `acme_dental` | `suspicious_powershell` (look-alike) |
| `S11` | `benign` | Internet scanner fails SSH 200x with zero successes | `acme_dental` | `failed_login_spike` (scanner noise) |
| `S12` | `benign` | RDP scanner fails `4625` 40x with zero successes | `northstar_legal` | `failed_login_spike` (scanner noise) |
