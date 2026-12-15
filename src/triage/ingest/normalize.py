"""Common event shape produced by both Linux and Windows log parsers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(slots=True)
class NormalizedEvent:
    """Standard fields extracted from one log line before saving to the events table."""

    ts_utc: datetime
    host: str
    event_type: str
    raw_line: str
    user: str | None = None
    src_ip: str | None = None
    process: str | None = None
    pid: int | None = None
    ppid: int | None = None
    cmdline: str | None = None
    fields: dict[str, Any] = field(default_factory=dict)
    parse_ok: bool = True

    def __post_init__(self) -> None:
        # Always store timestamps in UTC so rule windows work across timezones.
        if self.ts_utc.tzinfo is None:
            self.ts_utc = self.ts_utc.replace(tzinfo=UTC)
        else:
            self.ts_utc = self.ts_utc.astimezone(UTC)
