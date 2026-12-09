"""Sigma-style detection rule loader and evaluation engine."""

from triage.rules.engine import RuleEvalResult, evaluate_rules
from triage.rules.loader import RuleSpec, load_rules

__all__ = ["RuleEvalResult", "RuleSpec", "evaluate_rules", "load_rules"]
