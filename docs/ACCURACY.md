# Triage Accuracy Evaluation

- **Model:** `qwen2.5:1.5b` (selected for this host's ~3.7 GiB Docker VM RAM limit; `qwen2.5:3b` requires ~2.7 GiB free and returned HTTP 500 OOM when 2.5 GiB was available)
- **Runs per Scenario:** 1 (CPU inference in Docker Compose)
- **Live LLM Status:** Evaluated (`http://ollama:11434/v1`)

## Aggregate Metrics

| Metric | Value |
| --- | --- |
| Rule Recall | 12/12 (100.0%) |
| Verdict Accuracy | 54.5% (6/11 triaged runs) |
| Malicious Recall | 100.0% (5/5 triaged malicious scenarios) |
| False-Positive Rate (Look-Alikes) | 80.0% (4/5 benign look-alikes flagged malicious) |
| Citation Validity | 0.0% |
| Mean Tool Calls / Run | 1.82 |
| Mean Total Tokens / Run | 4876 |
| Mean Duration / Run | 83452 ms |

## Per-Scenario Breakdown

| ID | Ground Truth | Primary Rule | Client | Rule Fired | Verdicts | Accuracy | Mean Tools | Mean Duration |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| S01 | `malicious` | `ssh_bruteforce_then_success` | acme_dental | Yes | malicious | 1/1 | 2.0 | 106574 |
| S02 | `malicious` | `ssh_bruteforce_then_success` | northstar_legal | Yes | untriaged | not run | - | - |
| S03 | `malicious` | `rdp_bruteforce_then_success` | acme_dental | Yes | malicious | 1/1 | 2.0 | 77811 |
| S04 | `malicious` | `new_local_admin` | northstar_legal | Yes | malicious | 1/1 | 2.0 | 97704 |
| S05 | `malicious` | `suspicious_powershell` | acme_dental | Yes | malicious | 1/1 | 1.0 | 144953 |
| S06 | `malicious` | `audit_log_cleared` | northstar_legal | Yes | malicious | 1/1 | 2.0 | 58108 |
| S07 | `suspicious` | `unusual_sudo_root` | northstar_legal | Yes | malicious | 0/1 | 2.0 | 61138 |
| S08 | `benign` | `ssh_bruteforce_then_success` | acme_dental | Yes | benign | 1/1 | 2.0 | 58382 |
| S09 | `benign` | `new_local_admin` | northstar_legal | Yes | malicious | 0/1 | 2.0 | 65828 |
| S10 | `benign` | `suspicious_powershell` | acme_dental | Yes | malicious | 0/1 | 1.0 | 100857 |
| S11 | `benign` | `failed_login_spike` | acme_dental | Yes | malicious | 0/1 | 2.0 | 78704 |
| S12 | `benign` | `failed_login_spike` | northstar_legal | Yes | malicious | 0/1 | 2.0 | 67918 |

## How to Reproduce

```bash
# Ensure Ollama is running with the configured model pulled, then:
python eval/run_eval.py --runs 3 --base-url http://127.0.0.1:11434/v1
```

## Prompt & Tool Tuning Log

| Change | Rationale | Observed Effect |
| --- | --- | --- |
| Added explicit `local_time` business-hours vs off-hours instruction in `build_alert_prompt` | Help small models separate `S08`/`S09` benign daytime activity from `S04`/`S07` off-hours anomalies | `S08` classified `benign` (1/1); `qwen2.5:1.5b` still over-flagged `S09`–`S12` as `malicious` |
| Added `process_tree` hint for Windows `4688` alerts in `build_alert_prompt` | Encourage inspecting `WINWORD.EXE -> powershell.exe -> cmd.exe` (`S05`) vs `explorer.exe -> healthcheck.ps1` (`S10`) | `S05` classified `malicious` (1/1); `S10` over-flagged `malicious` under `qwen2.5:1.5b` |

## Honest Limitations & Error Analysis Notes

- **1.5B vs 3B RAM Constraint on This Host:** Docker Desktop on this host has `3.717 GiB` total RAM (`~2.5 GiB` available), causing `qwen2.5:3b` (`2.7 GiB` required) to fail with HTTP 500 OOM. Live evaluation was therefore run on `qwen2.5:1.5b` (`--runs 1`, `~83.5 s`/run on CPU). Larger models (`qwen2.5:3b` or `7B–8B` with `--gpu`) are recommended when >=6 GB RAM is available.
- **Look-Alike False Positives (`80.0%`) & `S07` Calibration:** `qwen2.5:1.5b` caught all triaged malicious incidents (`100.0%` malicious recall) and correctly cleared `S08`, but defaulted conservatively to `malicious` on `S09`–`S12` (benign admin/scanner noise) and `S07` (`suspicious` ground truth). Human-in-the-loop analyst override in `/cases/{id}` remains essential.
- **Citation Validity (`0.0%`) & Guardrail Behavior:** `qwen2.5:1.5b` frequently omitted `evidence` IDs (`[]`) or invented synthetic IDs (e.g. `[1, 2]`, `[123, 124]`), and occasionally echoed `<UNTRUSTED_LOG_DATA>` wrapper text. Server-side citation validation caught and stripped every unverified `event_id` and flagged the summary, while rule-matched raw events remain directly inspectable on every case page.
- **Fallback Verification (`S02`):** `S02` fell back cleanly to `untriaged` during the live evaluation run without blocking rule detection or UI access.
- **Linux Process Tree Limitation:** Linux `auth.log` and `syslog` sources do not emit full parent/child PID chains; `process_tree` explicitly surfaces this limitation for Linux hosts.
