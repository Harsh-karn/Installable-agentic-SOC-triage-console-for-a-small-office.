"""Linux auth.log and syslog parser.

Linux syslog lines omit the year (e.g. 'Dec  4 03:12:00'), so we infer the year
from config/last event and roll forward when logs cross Dec -> Jan.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

from triage.ingest.normalize import NormalizedEvent

_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

_SYSLOG_RE = re.compile(
    r"^(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<msg>.*)$"
)

_SSH_FAILED_RE = re.compile(
    r"^Failed\s+(?P<method>\S+)\s+for\s+(?:(?P<invalid>invalid\s+user)\s+)?"
    r"(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)\s+port\s+(?P<port>\d+)"
)

_SSH_INVALID_USER_RE = re.compile(
    r"^Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)

_SSH_ACCEPTED_RE = re.compile(
    r"^Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+"
    r"(?P<src_ip>\S+)\s+port\s+(?P<port>\d+)"
)

_SUDO_RE = re.compile(
    r"^(?P<user>\S+)\s*:\s*TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>[^;]+?)\s*;\s*"
    r"USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<cmdline>.+)$"
)

_CRON_RE = re.compile(r"^\((?P<user>[^)]+)\)\s+CMD\s+\((?P<cmdline>.+)\)$")


class SyslogYearTracker:
    """Keep track of the year across sequential syslog lines (handles Dec -> Jan rollover)."""

    def __init__(self, default_year: int = 2026, reference_month: int | None = None) -> None:
        self.current_year = default_year
        self.prev_month = reference_month

    def resolve(
        self,
        month: int,
        day: int,
        hour: int,
        minute: int,
        second: int,
        tz: ZoneInfo,
    ) -> datetime:
        # If logs jump from December to January, advance the year; vice-versa for out-of-order.
        if self.prev_month == 12 and month == 1:
            self.current_year += 1
        elif self.prev_month == 1 and month == 12:
            self.current_year -= 1
        self.prev_month = month

        local_dt = datetime(
            self.current_year,
            month,
            day,
            hour,
            minute,
            second,
            tzinfo=tz,
        )
        return local_dt.astimezone(UTC)


def parse_linux_line(
    raw_line: str,
    *,
    default_host: str = "unknown",
    timezone_name: str = "UTC",
    default_year: int = 2026,
    year_tracker: SyslogYearTracker | None = None,
    fallback_ts: datetime | None = None,
) -> NormalizedEvent:
    """Parse one Linux auth.log or syslog line into a NormalizedEvent."""
    line = raw_line.rstrip("\r\n")
    # Keep unrecognized or broken lines as 'unknown' instead of crashing ingestion.
    match = _SYSLOG_RE.match(line)
    if not match:
        return NormalizedEvent(
            ts_utc=fallback_ts or datetime.now(UTC),
            host=default_host,
            event_type="unknown",
            raw_line=line,
            fields={"parse_error": "invalid_syslog_header"},
            parse_ok=False,
        )

    tz = ZoneInfo(timezone_name)
    tracker = year_tracker or SyslogYearTracker(default_year=default_year)
    month = _MONTHS[match.group("month")]
    day = int(match.group("day"))
    hour = int(match.group("hour"))
    minute = int(match.group("minute"))
    second = int(match.group("second"))

    try:
        ts_utc = tracker.resolve(month, day, hour, minute, second, tz)
    except ValueError:
        return NormalizedEvent(
            ts_utc=fallback_ts or datetime.now(UTC),
            host=match.group("host") or default_host,
            event_type="unknown",
            raw_line=line,
            fields={"parse_error": "invalid_syslog_datetime"},
            parse_ok=False,
        )

    host = match.group("host")
    proc = match.group("proc")
    pid = int(match.group("pid")) if match.group("pid") else None
    msg = match.group("msg").strip()

    # Parse SSH failed / invalid-user / accepted login events used by brute-force rules.
    if proc == "sshd":
        if m := _SSH_FAILED_RE.match(msg):
            return NormalizedEvent(
                ts_utc=ts_utc,
                host=host,
                event_type="ssh_login_failed",
                raw_line=line,
                user=m.group("user"),
                src_ip=m.group("src_ip"),
                process=proc,
                pid=pid,
                fields={
                    "method": m.group("method"),
                    "port": int(m.group("port")),
                    "invalid_user": bool(m.group("invalid")),
                },
            )
        if m := _SSH_INVALID_USER_RE.match(msg):
            fields: dict[str, object] = {"invalid_user": True}
            if m.group("port"):
                fields["port"] = int(m.group("port"))
            return NormalizedEvent(
                ts_utc=ts_utc,
                host=host,
                event_type="ssh_login_failed",
                raw_line=line,
                user=m.group("user"),
                src_ip=m.group("src_ip"),
                process=proc,
                pid=pid,
                fields=fields,
            )
        if m := _SSH_ACCEPTED_RE.match(msg):
            return NormalizedEvent(
                ts_utc=ts_utc,
                host=host,
                event_type="ssh_login_success",
                raw_line=line,
                user=m.group("user"),
                src_ip=m.group("src_ip"),
                process=proc,
                pid=pid,
                fields={
                    "method": m.group("method"),
                    "port": int(m.group("port")),
                },
            )

    # Parse sudo command invocations (used by the unusual_sudo_root rule).
    if proc == "sudo" and (m := _SUDO_RE.match(msg)):
        return NormalizedEvent(
            ts_utc=ts_utc,
            host=host,
            event_type="sudo_command",
            raw_line=line,
            user=m.group("user"),
            process=proc,
            pid=pid,
            cmdline=m.group("cmdline").strip(),
            fields={
                "tty": m.group("tty"),
                "pwd": m.group("pwd").strip(),
                "target_user": m.group("target_user"),
            },
        )

    # Parse scheduled cron jobs so noise stays separated from interactive activity.
    if proc.upper() == "CRON" and (m := _CRON_RE.match(msg)):
        return NormalizedEvent(
            ts_utc=ts_utc,
            host=host,
            event_type="cron_exec",
            raw_line=line,
            user=m.group("user"),
            process=proc,
            pid=pid,
            cmdline=m.group("cmdline").strip(),
            fields={},
        )

    # Keep any other valid syslog lines (like systemd messages) as searchable 'unknown' events.
    return NormalizedEvent(
        ts_utc=ts_utc,
        host=host,
        event_type="unknown",
        raw_line=line,
        process=proc,
        pid=pid,
        fields={"message": msg},
        parse_ok=True,
    )
