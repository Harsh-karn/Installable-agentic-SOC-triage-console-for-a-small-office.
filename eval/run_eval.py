"""Accuracy evaluation script for checking rule recall and LLM verdicts on sample scenarios.

Creates a fresh temporary SQLite DB, ingests sample/ logs, checks how many of the
12 labeled scenarios in labels.json fired rules, and (if Ollama is running) runs
triage multiple times per scenario to write docs/ACCURACY.md.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from sqlalchemy import select

from triage import PROJECT_ROOT
from triage.agent.llm import LLMClient, OpenAICompatibleLLMClient
from triage.agent.worker import triage_case
from triage.config import Settings, get_settings
from triage.db import create_db_engine, create_session_factory, session_scope
from triage.ingest.watcher import ingest_directory
from triage.models import AgentRun, Alert, Case, Client, Event, Source
from triage.rules.engine import evaluate_rules


@dataclass(slots=True)
class ScenarioRunResult:
    scenario_id: str
    ground_truth: str
    primary_rule: str
    run_idx: int
    rule_matched: bool
    triage_state: str
    verdict: str
    confidence: float
    cited_events: int
    invalid_citations: int
    tool_calls: int
    total_tokens: int
    duration_ms: int
    error: str | None = None


@dataclass(slots=True)
class EvalSummary:
    model: str
    runs_per_scenario: int
    total_scenarios: int
    rules_matched: int
    rule_recall: float
    verdict_accuracy: float | None
    malicious_recall: float | None
    lookalike_fp_rate: float | None
    citation_validity: float | None
    mean_tool_calls: float | None
    mean_tokens: float | None
    mean_duration_ms: float | None
    results: list[ScenarioRunResult] = field(default_factory=list)
    scenario_rows: list[dict[str, Any]] = field(default_factory=list)


def _match_scenario_to_case(
    session: Any,
    scenario: dict[str, Any],
    cases_with_alerts: list[tuple[Case, Alert]],
) -> tuple[Case, Alert] | None:
    """Find the ingested Alert/Case matching one ground-truth scenario from labels.json."""
    primary_rule = scenario["primary_rule"]
    target_client = scenario["client"]
    ev_lines = {
        (item["source_file"], int(item["line_no"])) for item in scenario.get("evidence_lines", [])
    }

    for case, alert in cases_with_alerts:
        if alert.rule_id != primary_rule:
            continue
        client = session.get(Client, case.client_id)
        if client is None or client.name != target_client:
            continue

        ev_ids = alert.evidence_event_ids or []
        if ev_ids:
            rows = session.execute(
                select(Event.line_no, Source.path)
                .join(Source, Event.source_id == Source.id)
                .where(Event.id.in_(ev_ids))
            ).all()
            for line_no, src_path in rows:
                norm_path = src_path.replace("\\", "/")
                if any(norm_path.endswith(sf) and line_no == ln for sf, ln in ev_lines):
                    return case, alert

        # Fallback match by window overlap
        w_start = datetime.fromisoformat(scenario["window_start"])
        w_end = datetime.fromisoformat(scenario["window_end"])
        if alert.window_start <= w_end and alert.window_end >= w_start:
            return case, alert

    return None


def compute_summary(
    *,
    model: str,
    runs_per_scenario: int,
    scenarios: list[dict[str, Any]],
    matched_map: dict[str, bool],
    run_results: list[ScenarioRunResult],
) -> EvalSummary:
    total_sc = len(scenarios)
    rules_matched = sum(1 for sc in scenarios if matched_map.get(sc["scenario_id"], False))
    rule_recall = rules_matched / total_sc if total_sc else 0.0

    triaged_runs = [r for r in run_results if r.triage_state == "triaged"]
    if triaged_runs:
        verdict_accuracy = sum(1 for r in triaged_runs if r.verdict == r.ground_truth) / len(
            triaged_runs
        )

        mal_runs = [r for r in triaged_runs if r.ground_truth == "malicious"]
        malicious_recall = (
            sum(1 for r in mal_runs if r.verdict == "malicious") / len(mal_runs)
            if mal_runs
            else None
        )

        ben_runs = [r for r in triaged_runs if r.ground_truth == "benign"]
        lookalike_fp_rate = (
            sum(1 for r in ben_runs if r.verdict in ("malicious", "suspicious")) / len(ben_runs)
            if ben_runs
            else None
        )

        total_cited = sum(r.cited_events for r in triaged_runs)
        total_invalid = sum(r.invalid_citations for r in triaged_runs)
        if total_cited + total_invalid > 0:
            citation_validity = total_cited / (total_cited + total_invalid)
        else:
            citation_validity = 0.0

        mean_tool_calls = sum(r.tool_calls for r in triaged_runs) / len(triaged_runs)
        mean_tokens = sum(r.total_tokens for r in triaged_runs) / len(triaged_runs)
        mean_duration_ms = sum(r.duration_ms for r in triaged_runs) / len(triaged_runs)
    else:
        verdict_accuracy = None
        malicious_recall = None
        lookalike_fp_rate = None
        citation_validity = None
        mean_tool_calls = None
        mean_tokens = None
        mean_duration_ms = None

    scenario_rows: list[dict[str, Any]] = []
    for sc in scenarios:
        sid = sc["scenario_id"]
        sc_runs = [r for r in run_results if r.scenario_id == sid]
        tri_sc = [r for r in sc_runs if r.triage_state == "triaged"]
        verdicts = [r.verdict for r in sc_runs]
        correct = sum(1 for r in tri_sc if r.verdict == r.ground_truth)
        scenario_rows.append(
            {
                "scenario_id": sid,
                "ground_truth": sc["ground_truth"],
                "primary_rule": sc["primary_rule"],
                "client": sc["client"],
                "rule_matched": matched_map.get(sid, False),
                "runs_completed": len(tri_sc),
                "runs_total": len(sc_runs),
                "verdicts": verdicts,
                "accuracy_str": f"{correct}/{len(tri_sc)}" if tri_sc else "not run",
                "mean_tools": (
                    f"{sum(r.tool_calls for r in tri_sc) / len(tri_sc):.1f}" if tri_sc else "-"
                ),
                "mean_ms": (
                    f"{sum(r.duration_ms for r in tri_sc) / len(tri_sc):.0f}" if tri_sc else "-"
                ),
            }
        )

    return EvalSummary(
        model=model,
        runs_per_scenario=runs_per_scenario,
        total_scenarios=total_sc,
        rules_matched=rules_matched,
        rule_recall=rule_recall,
        verdict_accuracy=verdict_accuracy,
        malicious_recall=malicious_recall,
        lookalike_fp_rate=lookalike_fp_rate,
        citation_validity=citation_validity,
        mean_tool_calls=mean_tool_calls,
        mean_tokens=mean_tokens,
        mean_duration_ms=mean_duration_ms,
        results=run_results,
        scenario_rows=scenario_rows,
    )


def render_accuracy_markdown(summary: EvalSummary, *, llm_available: bool, note: str = "") -> str:
    def _pct(val: float | None) -> str:
        return f"{val * 100:.1f}%" if val is not None else "Pending live LLM run"

    def _num(val: float | None, fmt: str = ".1f", suffix: str = "") -> str:
        return f"{val:{fmt}}{suffix}" if val is not None else "Pending live LLM run"

    status_label = "Evaluated" if llm_available else "Offline / Pending live Ollama run"
    lines = [
        "# Triage Accuracy Evaluation",
        "",
        f"- **Model:** `{summary.model}`",
        f"- **Runs per Scenario:** {summary.runs_per_scenario}",
        f"- **Live LLM Status:** {status_label}",
    ]
    if note:
        lines.append(f"- **Notes:** {note}")

    rule_pct = (
        f"{summary.rules_matched}/{summary.total_scenarios} ({summary.rule_recall * 100:.1f}%)"
    )
    lines.extend(
        [
            "",
            "## Aggregate Metrics",
            "",
            "| Metric | Value |",
            "| --- | --- |",
            f"| Rule Recall | {rule_pct} |",
            f"| Verdict Accuracy | {_pct(summary.verdict_accuracy)} |",
            f"| Malicious Recall | {_pct(summary.malicious_recall)} |",
            f"| False-Positive Rate (Look-Alikes) | {_pct(summary.lookalike_fp_rate)} |",
            f"| Citation Validity | {_pct(summary.citation_validity)} |",
            f"| Mean Tool Calls / Run | {_num(summary.mean_tool_calls, '.2f')} |",
            f"| Mean Total Tokens / Run | {_num(summary.mean_tokens, '.0f')} |",
            f"| Mean Duration / Run | {_num(summary.mean_duration_ms, '.0f', ' ms')} |",
            "",
            "## Per-Scenario Breakdown",
            "",
            (
                "| ID | Ground Truth | Primary Rule | Client | Rule Fired | "
                "Verdicts | Accuracy | Mean Tools | Mean Duration |"
            ),
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )

    for row in summary.scenario_rows:
        rule_ok = "Yes" if row["rule_matched"] else "No"
        verdicts_str = ", ".join(row["verdicts"]) if row["verdicts"] else "-"
        lines.append(
            f"| {row['scenario_id']} | `{row['ground_truth']}` | `{row['primary_rule']}` | "
            f"{row['client']} | {rule_ok} | {verdicts_str} | {row['accuracy_str']} | "
            f"{row['mean_tools']} | {row['mean_ms']} |"
        )

    lines.extend(
        [
            "",
            "## How to Reproduce",
            "",
            "```bash",
            "# Ensure Ollama is running with the configured model pulled, then:",
            "python eval/run_eval.py --runs 3 --base-url http://127.0.0.1:11434/v1",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def run_evaluation(
    *,
    sample_dir: Path,
    rules_dir: Path,
    runs_per_scenario: int = 3,
    settings: Settings | None = None,
    llm_client: LLMClient | None = None,
    rules_only: bool = False,
) -> tuple[EvalSummary, bool]:
    cfg = settings or get_settings()
    labels = json.loads((sample_dir / "labels.json").read_text(encoding="utf-8"))
    scenarios: list[dict[str, Any]] = labels["scenarios"]

    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "eval.db"
        db_url = f"sqlite:///{db_path.as_posix()}"
        alembic_cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
        alembic_cfg.set_main_option("script_location", str(PROJECT_ROOT / "src/triage/migrations"))
        alembic_cfg.set_main_option("sqlalchemy.url", db_url)
        command.upgrade(alembic_cfg, "head")

        engine = create_db_engine(database_url=db_url, echo=False)
        factory = create_session_factory(engine)

        with session_scope(factory) as session:
            ingest_directory(session, sample_dir, default_year=cfg.ingest.default_year)
            evaluate_rules(session, rules_dir)
            cases_with_alerts = list(
                session.execute(select(Case, Alert).join(Alert, Case.alert_id == Alert.id)).all()
            )
            matched_cases: dict[str, int] = {}
            matched_map: dict[str, bool] = {}
            for sc in scenarios:
                pair = _match_scenario_to_case(session, sc, cases_with_alerts)
                if pair is not None:
                    matched_map[sc["scenario_id"]] = True
                    matched_cases[sc["scenario_id"]] = pair[0].id
                else:
                    matched_map[sc["scenario_id"]] = False

        llm_available = False
        run_results: list[ScenarioRunResult] = []

        if not rules_only:
            client = llm_client or OpenAICompatibleLLMClient(
                cfg.llm,
                api_key=cfg.secrets.llm_api_key.get_secret_value(),
            )
            if isinstance(client, OpenAICompatibleLLMClient):
                probe = client.check_health(timeout_seconds=2.5)
                llm_available = bool(probe.get("reachable") and probe.get("model_loaded"))
            else:
                llm_available = True

            if llm_available:
                for sc in scenarios:
                    sid = sc["scenario_id"]
                    case_id = matched_cases.get(sid)
                    if case_id is None:
                        continue
                    for r_idx in range(1, runs_per_scenario + 1):
                        triage_case(
                            engine=engine,
                            session_factory=factory,
                            case_id=case_id,
                            llm=client,
                            settings=cfg,
                        )
                        with session_scope(factory) as session:
                            case = session.get(Case, case_id)
                            run = session.scalar(
                                select(AgentRun)
                                .where(AgentRun.case_id == case_id)
                                .order_by(AgentRun.id.desc())
                                .limit(1)
                            )
                            assert case is not None and run is not None
                            cited = sum(
                                len(step.get("evidence") or []) for step in (case.timeline or [])
                            )
                            invalid_cnt = 0
                            if case.agent_summary and (
                                m := re.search(
                                    r"(\d+) invalid citation\(s\) stripped",
                                    case.agent_summary,
                                )
                            ):
                                invalid_cnt = int(m.group(1))
                            run_results.append(
                                ScenarioRunResult(
                                    scenario_id=sid,
                                    ground_truth=sc["ground_truth"],
                                    primary_rule=sc["primary_rule"],
                                    run_idx=r_idx,
                                    rule_matched=True,
                                    triage_state=case.triage_state,
                                    verdict=case.agent_verdict or "untriaged",
                                    confidence=float(case.agent_confidence or 0.0),
                                    cited_events=cited,
                                    invalid_citations=invalid_cnt,
                                    tool_calls=run.tool_calls,
                                    total_tokens=(run.prompt_tokens or 0)
                                    + (run.completion_tokens or 0),
                                    duration_ms=int(run.duration_ms or 0),
                                    error=run.error,
                                )
                            )

        engine.dispose()

    summary = compute_summary(
        model=cfg.llm.model,
        runs_per_scenario=runs_per_scenario,
        scenarios=scenarios,
        matched_map=matched_map,
        run_results=run_results,
    )
    return summary, llm_available


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate SOC triage accuracy on labeled scenarios."
    )
    parser.add_argument("--runs", type=int, default=3, help="Runs per scenario (default 3)")
    parser.add_argument("--base-url", default=None, help="Override LLM OpenAI base_url")
    parser.add_argument("--model", default=None, help="Override LLM model name")
    parser.add_argument(
        "--rules-only",
        action="store_true",
        help="Evaluate deterministic rule recall only without calling the LLM",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=PROJECT_ROOT / "docs/ACCURACY.md",
        help="Output Markdown path",
    )
    args = parser.parse_args()

    cfg = get_settings()
    if args.base_url:
        cfg.llm.base_url = args.base_url
    if args.model:
        cfg.llm.model = args.model

    summary, llm_ok = run_evaluation(
        sample_dir=PROJECT_ROOT / "sample",
        rules_dir=PROJECT_ROOT / "rules",
        runs_per_scenario=args.runs,
        settings=cfg,
        rules_only=args.rules_only,
    )
    note = ""
    if not llm_ok and not args.rules_only:
        note = (
            f"LLM endpoint `{cfg.llm.base_url}` with model `{cfg.llm.model}` was unreachable "
            "during this run; rule recall was measured against the 20,059-event sample dataset, "
            "and live LLM verdict metrics await a running Ollama runtime."
        )
        print(f"Warning: {note}", file=sys.stderr)

    md = render_accuracy_markdown(summary, llm_available=llm_ok, note=note)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(md, encoding="utf-8")
    pct = f"{summary.rule_recall * 100:.1f}%"
    print(f"Rule recall: {summary.rules_matched}/{summary.total_scenarios} ({pct})")
    if summary.verdict_accuracy is not None:
        print(f"Verdict accuracy: {summary.verdict_accuracy * 100:.1f}%")
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
