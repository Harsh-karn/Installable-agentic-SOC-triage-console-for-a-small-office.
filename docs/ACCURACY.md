# Triage Accuracy Evaluation

- **Model:** `qwen2.5:1.5b` (selected for this host's `3.717 GiB` Docker VM RAM limit; `qwen2.5:3b` requires `2.7 GiB` free and returned HTTP 500 OOM when `2.5 GiB` was available)
- **Runs per Scenario:** 1 (CPU inference in Docker Compose)
- **Live LLM Status:** Evaluated (`http://ollama:11434/v1`)

## Aggregate Metrics

| Metric | Value |
| --- | --- |
| Rule Recall | 12/12 (100.0%) |
| Verdict Accuracy | 20.0% (2/10 triaged runs) |
| Malicious Recall | 0.0% (0/6 triaged malicious scenarios; 5 hedged as `suspicious`, 1 `benign`) |
| False-Positive Rate (Look-Alikes) | 66.7% (2/3 triaged look-alikes flagged `suspicious`; `S11` cleared `benign`) |
| Citation Validity | 100.0% |
| Mean Tool Calls / Run | 1.50 |
| Mean Total Tokens / Run | 4358 |
| Mean Duration / Run | 142614 ms |

## Per-Scenario Breakdown

| ID | Ground Truth | Primary Rule | Client | Rule Fired | Verdicts | Accuracy | Mean Tools | Mean Duration |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| S01 | `malicious` | `ssh_bruteforce_then_success` | acme_dental | Yes | suspicious | 0/1 | 2.0 | 122453 |
| S02 | `malicious` | `ssh_bruteforce_then_success` | northstar_legal | Yes | suspicious | 0/1 | 2.0 | 80784 |
| S03 | `malicious` | `rdp_bruteforce_then_success` | acme_dental | Yes | benign | 0/1 | 2.0 | 84206 |
| S04 | `malicious` | `new_local_admin` | northstar_legal | Yes | suspicious | 0/1 | 1.0 | 222027 |
| S05 | `malicious` | `suspicious_powershell` | acme_dental | Yes | suspicious | 0/1 | 1.0 | 212612 |
| S06 | `malicious` | `audit_log_cleared` | northstar_legal | Yes | suspicious | 0/1 | 1.0 | 147835 |
| S07 | `suspicious` | `unusual_sudo_root` | northstar_legal | Yes | suspicious | 1/1 | 1.0 | 188413 |
| S08 | `benign` | `ssh_bruteforce_then_success` | acme_dental | Yes | suspicious | 0/1 | 2.0 | 100718 |
| S09 | `benign` | `new_local_admin` | northstar_legal | Yes | untriaged | not run | - | - |
| S10 | `benign` | `suspicious_powershell` | acme_dental | Yes | suspicious | 0/1 | 1.0 | 194610 |
| S11 | `benign` | `failed_login_spike` | acme_dental | Yes | benign | 1/1 | 2.0 | 72477 |
| S12 | `benign` | `failed_login_spike` | northstar_legal | Yes | untriaged | not run | - | - |

## How to Reproduce

```bash
# Ensure Ollama is running with the configured model pulled, then:
python eval/run_eval.py --runs 3 --base-url http://127.0.0.1:11434/v1
```

## Prompt & Tool Tuning Log

| Change | Rationale | Observed Effect |
| --- | --- | --- |
| Baseline live `qwen2.5:1.5b` run (`--runs 1`, `8936b5f`) | Establish CPU baseline when `qwen2.5:3b` hit 2.7 GiB OOM | Rule recall `12/12`, malicious recall `100.0%`, verdict accuracy `54.5%`, look-alike FP `80.0%`, citation validity `0.0%`, mean `83452 ms` |
| Removed `[123, 124]` placeholder IDs from `SYSTEM_PROMPT`, added `observed_ids` reminder in `loop.py` force/repair prompts, and clarified `failed_login_spike` zero-success benign rule | Stop `1.5B` from copying literal `[123, 124]` placeholders and reduce scanner look-alike false positives | Citation validity jumped `0.0% -> 100.0%`, look-alike FP dropped `80.0% -> 66.7%` (`S11` cleared `benign`), `S07` `1/1`, but `1.5B` hedged `malicious` scenarios (`S01, S02, S04-S06`) as `suspicious` (`0.0%` malicious recall) and mean duration rose to `142614 ms` |

## Honest Limitations & Error Analysis Notes

- **1.5B vs 3B RAM Constraint on This Host:** Docker Desktop on this host has `3.717 GiB` total RAM (`~2.5 GiB` available), causing `qwen2.5:3b` (`2.7 GiB` required) to fail with HTTP 500 OOM. Live evaluation was run on `qwen2.5:1.5b` on CPU. A >=6–8 GB RAM host running `qwen2.5:3b` or `7B–8B` (`--gpu`) is needed for both strong malicious recall and low look-alike false positives.
- **1.5B Verdict Calibration Tradeoff:** Removing placeholder IDs and providing `observed_ids` in repair prompts brought verified `Citation Validity` to `100.0%`, and `S11` / `S07` matched ground truth. However, `qwen2.5:1.5b` struggles to calibrate `"malicious"` vs `"suspicious"` simultaneously with `"benign"` exceptions, hedging 5/6 malicious incidents as `suspicious` and timing out on `S09`/`S12` (`untriaged` fallback).
- **Linux Process Tree Limitation:** Linux `auth.log` and `syslog` sources do not emit full parent/child PID chains; `process_tree` explicitly surfaces this limitation for Linux hosts.
