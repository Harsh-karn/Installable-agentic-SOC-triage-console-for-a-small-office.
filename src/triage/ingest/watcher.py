"""Log file and directory loader.

Tracks each file's inode and byte offset in the `sources` table so re-running
ingestion only parses newly appended lines and never creates duplicate events.
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from triage import PROJECT_ROOT
from triage.ingest.linux import SyslogYearTracker, parse_linux_line
from triage.ingest.normalize import NormalizedEvent
from triage.ingest.windows import parse_windows_line
from triage.models import Client, Event, IpReputation, Source

_FILENAME_TO_TYPE = {
    "auth.log": "linux_auth",
    "syslog": "linux_syslog",
    "security.jsonl": "windows_json",
    "security.json": "windows_json",
    "security.xml": "windows_xml",
}


@dataclass(slots=True)
class IngestResult:
    source_id: int
    path: str
    lines_added: int = 0
    lines_ok: int = 0
    lines_failed: int = 0
    new_event_ids: list[int] = field(default_factory=list)


@dataclass(slots=True)
class DirectoryIngestSummary:
    clients_processed: int = 0
    sources_processed: int = 0
    events_added: int = 0
    lines_failed: int = 0
    ip_reputation_loaded: int = 0
    results: list[IngestResult] = field(default_factory=list)


def resolve_source_path(raw_path: str) -> Path:
    p = Path(raw_path)
    if p.is_absolute():
        return p
    return PROJECT_ROOT / p


def _portable_path_str(path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(PROJECT_ROOT.resolve()).as_posix()
    except ValueError:
        return resolved.as_posix()


def load_ip_reputation(session: Session, csv_path: Path) -> int:
    """Idempotently load or update IP reputation entries from a local CSV file."""
    if not csv_path.exists():
        return 0
    count = 0
    existing = {row.ip_or_cidr: row for row in session.scalars(select(IpReputation)).all()}
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            ip_or_cidr = (row.get("ip_or_cidr") or "").strip()
            if not ip_or_cidr:
                continue
            category = (row.get("category") or "unknown").strip()
            source = (row.get("source") or "local_csv").strip()
            note = (row.get("note") or "").strip() or None
            if ip_or_cidr in existing:
                rec = existing[ip_or_cidr]
                rec.category = category
                rec.source = source
                rec.note = note
            else:
                rec = IpReputation(
                    ip_or_cidr=ip_or_cidr,
                    category=category,
                    source=source,
                    note=note,
                )
                session.add(rec)
                existing[ip_or_cidr] = rec
            count += 1
    session.flush()
    return count


def _iter_xml_records(
    raw_lines: list[tuple[int, str]],
) -> list[tuple[int, str]]:
    """Collapse multi-line <Event>...</Event> blocks or yield single-line <Event> entries."""
    records: list[tuple[int, str]] = []
    buffer: list[str] = []
    start_line = 0
    in_event = False

    for line_no, text in raw_lines:
        stripped = text.strip()
        if not stripped:
            continue
        if not in_event:
            if stripped.startswith("<?xml") or stripped in ("<Events>", "</Events>"):
                continue
            if "<Event" in stripped and "</Event>" in stripped:
                records.append((line_no, stripped))
            elif "<Event" in stripped:
                in_event = True
                start_line = line_no
                buffer = [text.rstrip("\r\n")]
            else:
                # Malformed line outside <Event>
                records.append((line_no, text))
        else:
            buffer.append(text.rstrip("\r\n"))
            if "</Event>" in stripped:
                records.append((start_line, "\n".join(buffer)))
                buffer = []
                in_event = False

    if in_event and buffer:
        records.append((start_line, "\n".join(buffer)))
    return records


def ingest_file(
    session: Session,
    source: Source,
    *,
    default_year: int = 2026,
) -> IngestResult:
    """Ingest new lines from `source` idempotently using byte_offset and (source_id, line_no)."""
    file_path = resolve_source_path(source.path)
    result = IngestResult(source_id=source.id, path=source.path)
    if not file_path.exists():
        return result

    stat = file_path.stat()
    inode = int(stat.st_ino) if stat.st_ino else None
    file_size = int(stat.st_size)

    # Reset to byte 0 if the log file was rotated (new inode) or truncated (smaller size).
    if (source.inode is not None and inode is not None and source.inode != inode) or (
        file_size < source.byte_offset
    ):
        source.byte_offset = 0

    # Nothing new appended since last run.
    if file_size == source.byte_offset and (source.inode is None or source.inode == inode):
        return result

    # Read only newly appended bytes from the last saved offset.
    with file_path.open("rb") as fh:
        fh.seek(source.byte_offset)
        chunk = fh.read()
        new_offset = fh.tell()

    if not chunk:
        return result

    text_lines = chunk.decode("utf-8", errors="replace").splitlines()
    if not text_lines:
        source.byte_offset = new_offset
        source.inode = inode
        return result

    max_existing_line = session.scalar(
        select(func.max(Event.line_no)).where(Event.source_id == source.id)
    )
    next_line_no = (
        1 if source.byte_offset == 0 and max_existing_line is None else (max_existing_line or 0) + 1
    )

    existing_line_nos: set[int] = set(
        session.scalars(
            select(Event.line_no).where(
                Event.source_id == source.id,
                Event.line_no >= next_line_no,
            )
        ).all()
    )

    client = session.get(Client, source.client_id)
    tz_name = client.timezone if client is not None else "UTC"
    year_tracker = SyslogYearTracker(
        default_year=source.last_event_at.year if source.last_event_at else default_year,
        reference_month=source.last_event_at.month if source.last_event_at else None,
    )

    numbered_lines = [(next_line_no + idx, line) for idx, line in enumerate(text_lines)]
    if source.type == "windows_xml":
        work_items = _iter_xml_records(numbered_lines)
    else:
        work_items = [(ln, txt) for ln, txt in numbered_lines if txt.strip() != ""]

    new_events: list[Event] = []
    fallback_ts: datetime | None = source.last_event_at

    for line_no, line_text in work_items:
        if line_no in existing_line_nos:
            continue

        parsed: NormalizedEvent
        if source.type in ("linux_auth", "linux_syslog"):
            parsed = parse_linux_line(
                line_text,
                default_host=source.host,
                timezone_name=tz_name,
                default_year=default_year,
                year_tracker=year_tracker,
                fallback_ts=fallback_ts,
            )
        elif source.type in ("windows_json", "windows_xml"):
            parsed = parse_windows_line(
                line_text,
                default_host=source.host,
                fallback_ts=fallback_ts,
            )
        else:
            parsed = NormalizedEvent(
                ts_utc=fallback_ts or datetime.now(UTC),
                host=source.host,
                event_type="unknown",
                raw_line=line_text,
                fields={"parse_error": f"unsupported_source_type:{source.type}"},
                parse_ok=False,
            )

        if parsed.parse_ok:
            fallback_ts = parsed.ts_utc
            result.lines_ok += 1
            source.lines_ok += 1
            if source.last_event_at is None or parsed.ts_utc > source.last_event_at:
                source.last_event_at = parsed.ts_utc
        else:
            result.lines_failed += 1
            source.lines_failed += 1

        ev = Event(
            source_id=source.id,
            line_no=line_no,
            ts_utc=parsed.ts_utc,
            host=parsed.host,
            event_type=parsed.event_type,
            user=parsed.user,
            src_ip=parsed.src_ip,
            process=parsed.process,
            pid=parsed.pid,
            ppid=parsed.ppid,
            cmdline=parsed.cmdline,
            fields=parsed.fields,
            raw_line=parsed.raw_line,
        )
        new_events.append(ev)

    if new_events:
        session.add_all(new_events)
        session.flush()
        result.lines_added = len(new_events)
        result.new_event_ids = [e.id for e in new_events]

    source.byte_offset = new_offset
    source.inode = inode
    session.flush()
    return result


def _discover_clients_spec(base_dir: Path) -> dict[str, dict[str, Any]]:
    clients_json = base_dir / "clients.json"
    if clients_json.exists():
        data = json.loads(clients_json.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data

    discovered: dict[str, dict[str, Any]] = {}
    for subdir in sorted(p for p in base_dir.iterdir() if p.is_dir()):
        sources: list[dict[str, str]] = []
        for f in sorted(subdir.iterdir()):
            if f.is_file() and f.name in _FILENAME_TO_TYPE:
                sources.append(
                    {
                        "host": f"{subdir.name}-host",
                        "type": _FILENAME_TO_TYPE[f.name],
                        "rel_path": f"{subdir.name}/{f.name}",
                    }
                )
        if sources:
            discovered[subdir.name] = {"timezone": "UTC", "sources": sources}
    return discovered


def ingest_directory(
    session: Session,
    base_dir: Path,
    *,
    default_year: int = 2026,
) -> DirectoryIngestSummary:
    """Ingest all client log sources from a folder (ignores labels.json ground truth)."""
    summary = DirectoryIngestSummary()
    spec = _discover_clients_spec(base_dir)

    rep_csv = base_dir / "ip_reputation.csv"
    if rep_csv.exists():
        summary.ip_reputation_loaded = load_ip_reputation(session, rep_csv)

    for client_name, client_cfg in spec.items():
        client = session.scalar(select(Client).where(Client.name == client_name))
        if client is None:
            client = Client(
                name=client_name,
                timezone=str(client_cfg.get("timezone") or "UTC"),
            )
            session.add(client)
            session.flush()
        summary.clients_processed += 1

        for src_cfg in client_cfg.get("sources", []):
            rel = src_cfg.get("rel_path") or src_cfg.get("path")
            if not rel:
                continue
            src_file = (base_dir / rel) if not Path(rel).is_absolute() else Path(rel)
            if not src_file.exists():
                continue
            portable_path = _portable_path_str(src_file)
            source = session.scalar(
                select(Source).where(
                    Source.client_id == client.id,
                    Source.path == portable_path,
                )
            )
            if source is None:
                source = Source(
                    client_id=client.id,
                    host=str(src_cfg.get("host") or client_name),
                    type=str(src_cfg["type"]),
                    path=portable_path,
                )
                session.add(source)
                session.flush()

            res = ingest_file(session, source, default_year=default_year)
            summary.sources_processed += 1
            summary.events_added += res.lines_added
            summary.lines_failed += res.lines_failed
            summary.results.append(res)

    return summary
