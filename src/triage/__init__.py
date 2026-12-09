"""Installable agentic SOC triage console package."""

from pathlib import Path

__all__ = ["__version__", "PROJECT_ROOT"]

_VERSION_FILE = Path(__file__).resolve().parents[2] / "VERSION"
__version__ = (
    _VERSION_FILE.read_text(encoding="utf-8").strip() if _VERSION_FILE.exists() else "0.1.0"
)
PROJECT_ROOT = Path(__file__).resolve().parents[2]
