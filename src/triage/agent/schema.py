"""Output format check and citation verifier for the AI agent's final JSON answer.

Every event_id cited by the model is checked against the IDs actually returned by
tools during that run; any guessed or made-up ID is stripped and flagged.
"""

from __future__ import annotations

import json
import re
from typing import Literal

from pydantic import BaseModel, Field, ValidationError


class TimelineEntry(BaseModel):
    ts: str = Field(min_length=1, max_length=64)
    text: str = Field(min_length=1, max_length=600)
    evidence: list[int] = Field(default_factory=list)


class AgentTriageOutput(BaseModel):
    verdict: Literal["malicious", "suspicious", "benign"]
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str = Field(min_length=1, max_length=2500)
    timeline: list[TimelineEntry] = Field(min_length=1)
    suggested_next_steps: list[str] = Field(default_factory=list)


_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", flags=re.DOTALL | re.IGNORECASE)


def extract_json_object(raw_text: str) -> str:
    """Extract a JSON object from raw model output (stripping markdown fences if present)."""
    text = raw_text.strip()
    if m := _FENCE_RE.search(text):
        return m.group(1).strip()
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        return text[start : end + 1]
    return text


def parse_agent_output(raw_text: str | None) -> AgentTriageOutput:
    """Parse and validate the final JSON triage response."""
    if not raw_text or not raw_text.strip():
        raise ValueError("Empty response from model")
    candidate = extract_json_object(raw_text)
    try:
        data = json.loads(candidate)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in agent output: {exc}") from exc
    try:
        return AgentTriageOutput.model_validate(data)
    except ValidationError as exc:
        raise ValueError(f"Agent JSON failed schema validation: {exc}") from exc


def validate_and_strip_citations(
    output: AgentTriageOutput,
    allowed_event_ids: set[int],
) -> tuple[AgentTriageOutput, list[int]]:
    """Keep only event_ids seen in tool results; return any invalid IDs separately."""
    invalid_ids: list[int] = []
    cleaned_timeline: list[TimelineEntry] = []

    for entry in output.timeline:
        valid_ev: list[int] = []
        for eid in entry.evidence:
            if eid in allowed_event_ids:
                if eid not in valid_ev:
                    valid_ev.append(eid)
            elif eid not in invalid_ids:
                invalid_ids.append(eid)
        cleaned_timeline.append(TimelineEntry(ts=entry.ts, text=entry.text, evidence=valid_ev))

    sanitized = output.model_copy(update={"timeline": cleaned_timeline})
    return sanitized, invalid_ids
