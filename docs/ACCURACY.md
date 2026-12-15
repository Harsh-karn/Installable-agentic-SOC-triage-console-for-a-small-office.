# Triage Accuracy Evaluation

- **Model:** `qwen2.5:3b`
- **Runs per Scenario:** 3
- **Live LLM Status:** Offline / Pending live Ollama run
- **Notes:** LLM endpoint `http://ollama:11434/v1` with model `qwen2.5:3b` was unreachable during this run; rule recall was measured against the 20,059-event sample dataset, and live LLM verdict metrics await a running Ollama runtime.

## Aggregate Metrics

| Metric | Value |
| --- | --- |
| Rule Recall | 12/12 (100.0%) |
| Verdict Accuracy | Pending live LLM run |
| Malicious Recall | Pending live LLM run |
| False-Positive Rate (Look-Alikes) | Pending live LLM run |
| Citation Validity | Pending live LLM run |
| Mean Tool Calls / Run | Pending live LLM run |
| Mean Total Tokens / Run | Pending live LLM run |
| Mean Duration / Run | Pending live LLM run |

## Per-Scenario Breakdown

| ID | Ground Truth | Primary Rule | Client | Rule Fired | Verdicts | Accuracy | Mean Tools | Mean Duration |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| S01 | `malicious` | `ssh_bruteforce_then_success` | acme_dental | Yes | - | not run | - | - |
| S02 | `malicious` | `ssh_bruteforce_then_success` | northstar_legal | Yes | - | not run | - | - |
| S03 | `malicious` | `rdp_bruteforce_then_success` | acme_dental | Yes | - | not run | - | - |
| S04 | `malicious` | `new_local_admin` | northstar_legal | Yes | - | not run | - | - |
| S05 | `malicious` | `suspicious_powershell` | acme_dental | Yes | - | not run | - | - |
| S06 | `malicious` | `audit_log_cleared` | northstar_legal | Yes | - | not run | - | - |
| S07 | `suspicious` | `unusual_sudo_root` | northstar_legal | Yes | - | not run | - | - |
| S08 | `benign` | `ssh_bruteforce_then_success` | acme_dental | Yes | - | not run | - | - |
| S09 | `benign` | `new_local_admin` | northstar_legal | Yes | - | not run | - | - |
| S10 | `benign` | `suspicious_powershell` | acme_dental | Yes | - | not run | - | - |
| S11 | `benign` | `failed_login_spike` | acme_dental | Yes | - | not run | - | - |
| S12 | `benign` | `failed_login_spike` | northstar_legal | Yes | - | not run | - | - |

## How to Reproduce

```bash
# Ensure Ollama is running with the configured model pulled, then:
python eval/run_eval.py --runs 3 --base-url http://127.0.0.1:11434/v1
```

## Phase 5.1 Prompt & Tool Tuning Log

| Change | Rationale | Observed Effect |
| --- | --- | --- |
| Added explicit `local_time` business-hours vs off-hours instruction in `build_alert_prompt` | Help 3B-class models separate `S08`/`S09` benign daytime activity from `S04`/`S07` off-hours anomalies | Rule recall remains `12/12 (100.0%)`; awaits live Ollama run |
| Added `process_tree` hint for Windows `4688` alerts in `build_alert_prompt` | Encourage inspecting `WINWORD.EXE -> powershell.exe -> cmd.exe` (`S05`) vs `explorer.exe -> healthcheck.ps1` (`S10`) | Verified in unit tests; awaits live Ollama run |

## Honest Limitations & Error Analysis Notes

- **Live Model Evaluation Pending:** Docker Desktop (`dockerDesktopLinuxEngine`) was not running during the Day 4/Day 5 checks on this host, so live Ollama inference numbers (`Verdict Accuracy`, `Malicious Recall`, `False-Positive Rate`, `Citation Validity`, tokens, latency) have not yet been collected and are intentionally left as `Pending live LLM run` rather than extrapolated.
- **Linux Process Tree Limitation:** Linux `auth.log` and `syslog` sources do not emit full parent/child PID chains; `process_tree` explicitly surfaces this limitation for Linux hosts.

