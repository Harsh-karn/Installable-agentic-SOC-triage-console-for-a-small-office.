"""Phase 4.4 tests for the accuracy evaluation harness and ACCURACY.md rendering."""

from __future__ import annotations

import json
from typing import Any

from eval.run_eval import render_accuracy_markdown, run_evaluation

from triage import PROJECT_ROOT
from triage.agent.llm import LLMResponse, LLMToolCall


class EvalFakeLLM:
    """Fake LLM that returns ground-truth-like verdicts with real cited event_ids."""

    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        timeout_seconds: float | None = None,
    ) -> LLMResponse:
        tool_msgs = [m for m in messages if m.get("role") == "tool"]
        if not tool_msgs:
            user_text = messages[-1]["content"]
            ctx = json.loads(user_text[user_text.find("{") : user_text.rfind("}") + 1])
            return LLMResponse(
                tool_calls=[
                    LLMToolCall(
                        id="c1",
                        name="search_logs",
                        arguments={
                            "around_ts": ctx["window_end_utc"],
                            "window_minutes": 15,
                            "limit": 10,
                        },
                    )
                ],
                prompt_tokens=100,
                completion_tokens=20,
                duration_ms=25,
            )

        raw_tool = tool_msgs[-1]["content"]
        tool_json = json.loads(raw_tool[raw_tool.find("{") : raw_tool.rfind("}") + 1])
        events = tool_json.get("events", [])
        ev_id = events[0]["event_id"]
        ts = events[0]["ts_utc"]

        user_text = messages[1]["content"]
        ctx = json.loads(user_text[user_text.find("{") : user_text.rfind("}") + 1])
        rule_id = ctx["rule_id"]
        verdict = "benign" if rule_id == "failed_login_spike" else "malicious"

        return LLMResponse(
            content=json.dumps(
                {
                    "verdict": verdict,
                    "confidence": 0.9,
                    "summary": f"Eval summary for {rule_id}.",
                    "timeline": [{"ts": ts, "text": "Matched event.", "evidence": [ev_id]}],
                    "suggested_next_steps": ["Review"],
                }
            ),
            prompt_tokens=200,
            completion_tokens=50,
            duration_ms=40,
        )


def test_eval_rules_only_matches_all_twelve_scenarios() -> None:
    summary, llm_ok = run_evaluation(
        sample_dir=PROJECT_ROOT / "sample",
        rules_dir=PROJECT_ROOT / "rules",
        runs_per_scenario=1,
        rules_only=True,
    )
    assert llm_ok is False
    assert summary.rules_matched == 12
    assert summary.total_scenarios == 12
    assert summary.rule_recall == 1.0
    assert summary.verdict_accuracy is None

    md = render_accuracy_markdown(summary, llm_available=False, note="Offline test")
    assert "12/12 (100.0%)" in md
    assert "Pending live LLM run" in md


def test_eval_with_fake_llm_computes_all_metrics() -> None:
    summary, llm_ok = run_evaluation(
        sample_dir=PROJECT_ROOT / "sample",
        rules_dir=PROJECT_ROOT / "rules",
        runs_per_scenario=2,
        llm_client=EvalFakeLLM(),
    )
    assert llm_ok is True
    assert summary.rules_matched == 12
    assert summary.verdict_accuracy is not None
    assert summary.malicious_recall == 1.0
    assert summary.lookalike_fp_rate is not None and summary.lookalike_fp_rate > 0.0
    assert summary.citation_validity == 1.0
    assert summary.mean_tool_calls == 1.0
    assert summary.mean_tokens == 370.0

    md = render_accuracy_markdown(summary, llm_available=True)
    assert "| Citation Validity | 100.0% |" in md
    assert "| S01 |" in md and "| S12 |" in md
