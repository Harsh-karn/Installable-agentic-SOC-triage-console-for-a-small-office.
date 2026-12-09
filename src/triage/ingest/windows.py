"""Windows Security event parser supporting flat JSON, nested Event.System/EventData, and XML."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from typing import Any

from triage.ingest.normalize import NormalizedEvent


def _parse_iso_utc(raw_ts: Any) -> datetime | None:
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return None
    text = raw_ts.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _parse_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text or text == "-":
            return None
        try:
            return int(text, 0)
        except ValueError:
            return None
    return None


def _clean_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text == "-":
        return None
    return text


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _extract_event_id(raw_id: Any) -> int | None:
    if isinstance(raw_id, dict):
        return _parse_int(raw_id.get("#text") or raw_id.get("text"))
    return _parse_int(raw_id)


def _extract_from_json(
    payload: dict[str, Any],
) -> tuple[int | None, datetime | None, str | None, dict[str, Any]]:
    if "Event" in payload and isinstance(payload["Event"], dict):
        event_obj = payload["Event"]
        system = event_obj.get("System") or {}
        event_id = _extract_event_id(system.get("EventID"))

        tc = system.get("TimeCreated")
        ts_raw = tc.get("SystemTime") if isinstance(tc, dict) else tc
        ts_utc = _parse_iso_utc(ts_raw)
        host = _clean_str(system.get("Computer"))

        raw_data = event_obj.get("EventData") or {}
        event_data: dict[str, Any] = {}
        if isinstance(raw_data, dict):
            data_items = raw_data.get("Data")
            if isinstance(data_items, list):
                for item in data_items:
                    if isinstance(item, dict) and "@Name" in item:
                        event_data[str(item["@Name"])] = item.get("#text")
            else:
                event_data = dict(raw_data)
        return event_id, ts_utc, host, event_data

    # Flat JSON shape
    event_id = _extract_event_id(payload.get("EventID") or payload.get("event_id"))
    ts_utc = _parse_iso_utc(payload.get("TimeCreated") or payload.get("timestamp"))
    host = _clean_str(payload.get("Computer") or payload.get("host"))
    return event_id, ts_utc, host, payload


def _extract_from_xml(
    xml_text: str,
) -> tuple[int | None, datetime | None, str | None, dict[str, Any]]:
    root = ET.fromstring(xml_text)
    if _strip_ns(root.tag) != "Event":
        return None, None, None, {}

    event_id: int | None = None
    ts_utc: datetime | None = None
    host: str | None = None
    event_data: dict[str, Any] = {}

    for child in root:
        name = _strip_ns(child.tag)
        if name == "System":
            for sys_node in child:
                s_name = _strip_ns(sys_node.tag)
                if s_name == "EventID":
                    event_id = _parse_int(sys_node.text)
                elif s_name == "TimeCreated":
                    ts_utc = _parse_iso_utc(sys_node.attrib.get("SystemTime") or sys_node.text)
                elif s_name == "Computer":
                    host = _clean_str(sys_node.text)
        elif name == "EventData":
            for data_node in child:
                if _strip_ns(data_node.tag) == "Data":
                    key = data_node.attrib.get("Name")
                    if key:
                        event_data[key] = data_node.text or ""

    return event_id, ts_utc, host, event_data


def _normalize_windows_fields(
    event_id: int,
    ts_utc: datetime,
    host: str,
    data: dict[str, Any],
    raw_line: str,
) -> NormalizedEvent:
    if event_id == 4624:
        return NormalizedEvent(
            ts_utc=ts_utc,
            host=host,
            event_type="windows_logon_success",
            raw_line=raw_line,
            user=_clean_str(data.get("TargetUserName")),
            src_ip=_clean_str(data.get("IpAddress")),
            fields={
                "event_id": 4624,
                "logon_type": _parse_int(data.get("LogonType")),
                "target_domain": _clean_str(data.get("TargetDomainName")),
                "workstation": _clean_str(data.get("WorkstationName")),
                "logon_process": _clean_str(data.get("LogonProcessName")),
            },
        )

    if event_id == 4625:
        return NormalizedEvent(
            ts_utc=ts_utc,
            host=host,
            event_type="windows_logon_failed",
            raw_line=raw_line,
            user=_clean_str(data.get("TargetUserName")),
            src_ip=_clean_str(data.get("IpAddress")),
            fields={
                "event_id": 4625,
                "logon_type": _parse_int(data.get("LogonType")),
                "target_domain": _clean_str(data.get("TargetDomainName")),
                "status": _clean_str(data.get("Status")),
            },
        )

    if event_id == 4688:
        return NormalizedEvent(
            ts_utc=ts_utc,
            host=host,
            event_type="windows_process_create",
            raw_line=raw_line,
            user=_clean_str(data.get("SubjectUserName")),
            process=_clean_str(data.get("NewProcessName")),
            pid=_parse_int(data.get("NewProcessId")),
            ppid=_parse_int(data.get("ProcessId")),
            cmdline=_clean_str(data.get("CommandLine")),
            fields={
                "event_id": 4688,
                "parent_process": _clean_str(data.get("ParentProcessName")),
                "subject_domain": _clean_str(data.get("SubjectDomainName")),
            },
        )

    if event_id == 4720:
        return NormalizedEvent(
            ts_utc=ts_utc,
            host=host,
            event_type="windows_user_created",
            raw_line=raw_line,
            user=_clean_str(data.get("SubjectUserName")),
            fields={
                "event_id": 4720,
                "target_user": _clean_str(data.get("TargetUserName")),
                "target_domain": _clean_str(data.get("TargetDomainName")),
                "subject_domain": _clean_str(data.get("SubjectDomainName")),
            },
        )

    if event_id == 4732:
        return NormalizedEvent(
            ts_utc=ts_utc,
            host=host,
            event_type="windows_group_member_added",
            raw_line=raw_line,
            user=_clean_str(data.get("SubjectUserName")),
            fields={
                "event_id": 4732,
                "group_name": _clean_str(data.get("TargetUserName")),
                "member_name": _clean_str(data.get("MemberName")),
                "target_sid": _clean_str(data.get("TargetSid")),
            },
        )

    if event_id == 1102:
        return NormalizedEvent(
            ts_utc=ts_utc,
            host=host,
            event_type="windows_audit_log_cleared",
            raw_line=raw_line,
            user=_clean_str(data.get("SubjectUserName")),
            fields={
                "event_id": 1102,
                "subject_domain": _clean_str(data.get("SubjectDomainName")),
                "subject_logon_id": _clean_str(data.get("SubjectLogonId")),
            },
        )

    return NormalizedEvent(
        ts_utc=ts_utc,
        host=host,
        event_type="unknown",
        raw_line=raw_line,
        user=_clean_str(data.get("SubjectUserName") or data.get("TargetUserName")),
        fields={"event_id": event_id},
        parse_ok=True,
    )


def parse_windows_line(
    raw_line: str,
    *,
    default_host: str = "unknown",
    fallback_ts: datetime | None = None,
) -> NormalizedEvent:
    """Parse one Windows Security event line (flat JSON, nested JSON, or XML)."""
    line = raw_line.rstrip("\r\n")
    stripped = line.lstrip()

    def _failed(err: str) -> NormalizedEvent:
        return NormalizedEvent(
            ts_utc=fallback_ts or datetime.now(UTC),
            host=default_host,
            event_type="unknown",
            raw_line=line,
            fields={"parse_error": err},
            parse_ok=False,
        )

    if not stripped:
        return _failed("empty_line")

    try:
        if stripped.startswith("<"):
            event_id, ts_utc, host, data = _extract_from_xml(stripped)
        else:
            parsed = json.loads(stripped)
            if not isinstance(parsed, dict):
                return _failed("json_not_object")
            event_id, ts_utc, host, data = _extract_from_json(parsed)
    except (json.JSONDecodeError, ET.ParseError):
        return _failed("malformed_payload")

    if event_id is None or ts_utc is None:
        return _failed("missing_event_id_or_timestamp")

    return _normalize_windows_fields(
        event_id=event_id,
        ts_utc=ts_utc,
        host=host or default_host,
        data=data,
        raw_line=line,
    )
