from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from web.models import AuditRequest
from web.schemas import ScanRecord

MIN_DATETIME = datetime.min.replace(tzinfo=timezone.utc)
SUCCESSFUL_STATUSES = {"completed", "finished"}


def build_scan_history_index(records: list[ScanRecord]) -> dict[str, datetime]:
    history: dict[str, datetime] = {}
    for record in records:
        container_id = _container_id(record)
        if not container_id:
            continue
        if record.status.strip().lower() not in SUCCESSFUL_STATUSES:
            continue
        finished_at = _parse_datetime(record.finished_at)
        if finished_at is None:
            continue

        current = history.get(container_id)
        if current is None or finished_at > current:
            history[container_id] = finished_at
    return history


def get_container_last_successful_scan_at(store: Any, cms_container_id: str) -> datetime | None:
    container_id = str(cms_container_id or "").strip()
    if not container_id or not hasattr(store, "list_scans"):
        return None
    return build_scan_history_index(list(store.list_scans())).get(container_id)


def has_container_scan_history(store: Any, cms_container_id: str) -> bool:
    return get_container_last_successful_scan_at(store, cms_container_id) is not None


def build_request_priority_key(
    request: AuditRequest,
    history_index: dict[str, datetime],
) -> tuple[str, int, datetime, str]:
    last_scan_at = history_index.get(request.cms_container_id)
    has_scan_history = last_scan_at is not None
    return (
        request.created_at,
        1 if has_scan_history else 0,
        last_scan_at or MIN_DATETIME,
        request.id,
    )


def build_scan_record_priority_key(
    record: ScanRecord,
    history_index: dict[str, datetime],
) -> tuple[str, int, datetime, str]:
    return build_request_priority_key(AuditRequest.from_scan_record(record), history_index)


def _container_id(record: ScanRecord) -> str:
    return str(record.container or "").strip()


def _parse_datetime(value: Any) -> datetime | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


__all__ = [
    "build_request_priority_key",
    "build_scan_history_index",
    "build_scan_record_priority_key",
    "get_container_last_successful_scan_at",
    "has_container_scan_history",
]
