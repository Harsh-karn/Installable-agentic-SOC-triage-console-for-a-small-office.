"""YAML rule loader and validator for our Sigma-style detection rules.

Supports three rule types:
- single: matches one dangerous event (e.g. suspicious PowerShell or audit log cleared)
- threshold: matches N+ events in a time window (e.g. failed login spike)
- sequence: matches step A followed by step B within a time window (e.g. brute force -> login)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, model_validator


class EventMatcher(BaseModel):
    event_type: str | None = None
    event_types: list[str] = Field(default_factory=list)
    fields_eq: dict[str, Any] = Field(default_factory=dict)
    fields_in: dict[str, list[Any]] = Field(default_factory=dict)
    cmdline_regex_any: list[str] = Field(default_factory=list)
    parent_process_in: list[str] = Field(default_factory=list)
    process_in: list[str] = Field(default_factory=list)
    user_not_in: list[str] = Field(default_factory=list)
    local_hours_outside: tuple[int, int] | None = None
    min_count: int = Field(default=1, ge=1)
    window_seconds: int = Field(default=600, ge=1)

    @model_validator(mode="after")
    def _validate_event_type(self) -> EventMatcher:
        if not self.event_type and not self.event_types:
            raise ValueError("EventMatcher requires 'event_type' or 'event_types'")
        return self


class SequenceFollowup(BaseModel):
    event_type: str | None = None
    event_types: list[str] = Field(default_factory=list)
    fields_eq: dict[str, Any] = Field(default_factory=dict)
    fields_in: dict[str, list[Any]] = Field(default_factory=dict)
    within_seconds: int = Field(default=900, ge=1)

    @model_validator(mode="after")
    def _validate_event_type(self) -> SequenceFollowup:
        if not self.event_type and not self.event_types:
            raise ValueError("SequenceFollowup requires 'event_type' or 'event_types'")
        return self


class RuleSpec(BaseModel):
    id: str
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    description: str = ""
    logsource: dict[str, str] = Field(default_factory=dict)
    kind: Literal["single", "threshold", "sequence"]
    group_by: list[str] = Field(default_factory=lambda: ["client_id", "src_ip"])
    selection: EventMatcher | None = None
    first: EventMatcher | None = None
    then: SequenceFollowup | None = None
    exclude_if_followup: SequenceFollowup | None = None

    @model_validator(mode="after")
    def _validate_kind_fields(self) -> RuleSpec:
        if self.kind in ("single", "threshold") and self.selection is None:
            raise ValueError(f"Rule {self.id} ({self.kind}) requires 'selection'")
        if self.kind == "sequence" and (self.first is None or self.then is None):
            raise ValueError(f"Rule {self.id} (sequence) requires 'first' and 'then'")
        return self


def load_rules(rules_dir: Path) -> list[RuleSpec]:
    """Load and validate all YAML rule definitions from `rules_dir`."""
    if not rules_dir.exists():
        return []
    rules: list[RuleSpec] = []
    for path in sorted(list(rules_dir.glob("*.yml")) + list(rules_dir.glob("*.yaml"))):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if raw is None:
            continue
        rules.append(RuleSpec.model_validate(raw))
    return rules
