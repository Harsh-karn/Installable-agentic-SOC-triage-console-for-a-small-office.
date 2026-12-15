"""Main AI investigation loop with tool-call limits, timeouts, retry, and citation checks."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import Engine

from triage.agent.llm import LLMClient, LLMError
from triage.agent.prompts import SYSTEM_PROMPT, build_alert_prompt, wrap_untrusted_tool_output
from triage.agent.schema import AgentTriageOutput, parse_agent_output, validate_and_strip_citations
from triage.agent.tools import TOOL_DEFINITIONS, execute_tool
from triage.config import AgentConfig, LLMConfig


@dataclass(slots=True)
class RecordedStep:
    idx: int
    role: str
    content: str | None = None
    tool_name: str | None = None
    tool_args: dict[str, Any] | None = None
    tool_result: Any | None = None
    duration_ms: int | None = None


@dataclass(slots=True)
class AgentLoopResult:
    success: bool
    output: AgentTriageOutput | None = None
    invalid_citations: list[int] = field(default_factory=list)
    steps: list[RecordedStep] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    tool_calls: int = 0
    duration_ms: int = 0
    error: str | None = None


def _remaining_budget(started: float, run_timeout_seconds: float) -> float:
    return run_timeout_seconds - (time.perf_counter() - started)


def _normalize_tool_args(raw_args: dict[str, Any] | str) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        return raw_args
    try:
        parsed = json.loads(raw_args) if raw_args.strip() else {}
        return parsed if isinstance(parsed, dict) else {"raw": parsed}
    except json.JSONDecodeError:
        return {"raw": raw_args}


def run_triage_agent(
    *,
    engine: Engine,
    llm: LLMClient,
    alert_context: dict[str, Any],
    llm_cfg: LLMConfig | None = None,
    agent_cfg: AgentConfig | None = None,
) -> AgentLoopResult:
    """Let the LLM investigate an alert step-by-step with read-only tools, then verify output."""
    lcfg = llm_cfg or LLMConfig()
    acfg = agent_cfg or AgentConfig()
    run_start = time.perf_counter()

    user_prompt = build_alert_prompt(**alert_context)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]
    steps: list[RecordedStep] = [
        RecordedStep(idx=0, role="system", content=SYSTEM_PROMPT),
        RecordedStep(idx=1, role="user", content=user_prompt),
    ]

    total_prompt_tokens = 0
    total_completion_tokens = 0
    total_tool_calls = 0
    allowed_event_ids: set[int] = set()
    final_raw_text: str | None = None

    try:
        # Step 1: Loop up to max_tool_calls turns while the model keeps requesting tools.
        while total_tool_calls < lcfg.max_tool_calls:
            rem = _remaining_budget(run_start, lcfg.run_timeout_seconds)
            if rem <= 0:
                raise TimeoutError(
                    f"Agent total run timeout exceeded ({lcfg.run_timeout_seconds}s)"
                )
            call_timeout = min(float(lcfg.call_timeout_seconds), rem)

            resp = llm.chat(messages, tools=TOOL_DEFINITIONS, timeout_seconds=call_timeout)
            total_prompt_tokens += resp.prompt_tokens
            total_completion_tokens += resp.completion_tokens

            if not resp.tool_calls:
                steps.append(
                    RecordedStep(
                        idx=len(steps),
                        role="assistant",
                        content=resp.content,
                        duration_ms=resp.duration_ms,
                    )
                )
                final_raw_text = resp.content
                break

            assistant_msg: dict[str, Any] = {
                "role": "assistant",
                "content": resp.content or "",
                "tool_calls": [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.name,
                            "arguments": (
                                json.dumps(tc.arguments)
                                if isinstance(tc.arguments, dict)
                                else tc.arguments
                            ),
                        },
                    }
                    for tc in resp.tool_calls
                ],
            }
            messages.append(assistant_msg)
            steps.append(
                RecordedStep(
                    idx=len(steps),
                    role="assistant",
                    content=resp.content,
                    duration_ms=resp.duration_ms,
                )
            )

            for tc in resp.tool_calls:
                if total_tool_calls >= lcfg.max_tool_calls:
                    tool_msg_content = json.dumps(
                        {"error": f"Tool call limit ({lcfg.max_tool_calls}) reached."}
                    )
                    messages.append(
                        {"role": "tool", "tool_call_id": tc.id, "content": tool_msg_content}
                    )
                    steps.append(
                        RecordedStep(
                            idx=len(steps),
                            role="tool",
                            tool_name=tc.name,
                            tool_args=_normalize_tool_args(tc.arguments),
                            tool_result={"error": "tool_call_limit_reached"},
                            duration_ms=0,
                        )
                    )
                    continue

                total_tool_calls += 1
                tool_res = execute_tool(engine, tc.name, tc.arguments, agent_cfg=acfg)
                allowed_event_ids.update(tool_res.returned_event_ids)

                wrapped = wrap_untrusted_tool_output(tc.name, tool_res.output)
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": wrapped,
                    }
                )
                steps.append(
                    RecordedStep(
                        idx=len(steps),
                        role="tool",
                        content=wrapped,
                        tool_name=tc.name,
                        tool_args=_normalize_tool_args(tc.arguments),
                        tool_result=tool_res.output,
                        duration_ms=tool_res.duration_ms,
                    )
                )

        # Step 2: If the model used all tool calls without answering, ask for final JSON now.
        if final_raw_text is None:
            rem = _remaining_budget(run_start, lcfg.run_timeout_seconds)
            if rem <= 0:
                raise TimeoutError(
                    f"Agent total run timeout exceeded ({lcfg.run_timeout_seconds}s)"
                )
            observed_ids = sorted(allowed_event_ids)[:20]
            ids_hint = (
                f" Valid integer event_ids from your tool results: {observed_ids}."
                if observed_ids
                else ""
            )
            force_prompt = (
                "Tool call limit reached. Do not call any more tools. "
                "Output ONLY the final JSON verdict now using the evidence already gathered."
                f"{ids_hint}"
            )
            messages.append({"role": "user", "content": force_prompt})
            steps.append(RecordedStep(idx=len(steps), role="user", content=force_prompt))

            resp = llm.chat(
                messages,
                tools=None,
                timeout_seconds=min(float(lcfg.call_timeout_seconds), rem),
            )
            total_prompt_tokens += resp.prompt_tokens
            total_completion_tokens += resp.completion_tokens
            final_raw_text = resp.content
            steps.append(
                RecordedStep(
                    idx=len(steps),
                    role="assistant",
                    content=resp.content,
                    duration_ms=resp.duration_ms,
                )
            )

        # Step 3: Parse JSON; if broken, give the model one chance to fix formatting.
        parsed_output: AgentTriageOutput | None = None
        try:
            parsed_output = parse_agent_output(final_raw_text)
        except ValueError as first_err:
            rem = _remaining_budget(run_start, lcfg.run_timeout_seconds)
            if rem <= 0:
                raise TimeoutError(
                    f"Agent total run timeout exceeded ({lcfg.run_timeout_seconds}s)"
                ) from first_err

            observed_ids = sorted(allowed_event_ids)[:20]
            ids_hint = (
                f" Use ONLY integer event_ids from your tool results: {observed_ids}."
                if observed_ids
                else ""
            )
            repair_prompt = (
                f"Your previous response was invalid ({first_err}). "
                "Reply with ONLY a valid JSON object (no prose or markdown) with keys: "
                "verdict ('malicious'|'suspicious'|'benign'), confidence (0.0-1.0), summary, "
                "timeline (non-empty list of {ts, text, evidence: [<event_id from logs>]}), "
                f"and suggested_next_steps.{ids_hint}"
            )
            messages.append({"role": "assistant", "content": final_raw_text or ""})
            messages.append({"role": "user", "content": repair_prompt})
            steps.append(RecordedStep(idx=len(steps), role="user", content=repair_prompt))

            retry_resp = llm.chat(
                messages,
                tools=None,
                timeout_seconds=min(float(lcfg.call_timeout_seconds), rem),
            )
            total_prompt_tokens += retry_resp.prompt_tokens
            total_completion_tokens += retry_resp.completion_tokens
            steps.append(
                RecordedStep(
                    idx=len(steps),
                    role="assistant",
                    content=retry_resp.content,
                    duration_ms=retry_resp.duration_ms,
                )
            )
            parsed_output = parse_agent_output(retry_resp.content)

        # Step 4: Drop any cited event_id that never came from a real tool call.
        sanitized, invalid_citations = validate_and_strip_citations(
            parsed_output, allowed_event_ids
        )
        elapsed_ms = int((time.perf_counter() - run_start) * 1000)
        return AgentLoopResult(
            success=True,
            output=sanitized,
            invalid_citations=invalid_citations,
            steps=steps,
            prompt_tokens=total_prompt_tokens,
            completion_tokens=total_completion_tokens,
            tool_calls=total_tool_calls,
            duration_ms=elapsed_ms,
        )

    except (LLMError, TimeoutError, ValueError, Exception) as exc:
        elapsed_ms = int((time.perf_counter() - run_start) * 1000)
        return AgentLoopResult(
            success=False,
            output=None,
            steps=steps,
            prompt_tokens=total_prompt_tokens,
            completion_tokens=total_completion_tokens,
            tool_calls=total_tool_calls,
            duration_ms=elapsed_ms,
            error=str(exc),
        )
