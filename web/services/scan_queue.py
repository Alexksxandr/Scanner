from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

from web.models import AuditRequest
from web.schemas import ScanRecord
from web.services.agent_busy import is_agent_busy
from web.services.scan_history import build_scan_history_index, build_scan_record_priority_key


def get_next_queued_request_for_agent(store: Any, agent_id: str) -> AuditRequest | None:
    record = _get_next_queued_scan_for_agent(store, agent_id)
    return AuditRequest.from_scan_record(record) if record is not None else None


def claim_next_queued_request_for_agent(store: Any, agent_id: str) -> AuditRequest | None:
    record = _claim_next_queued_scan_for_agent(store, agent_id)
    return AuditRequest.from_scan_record(record) if record is not None else None


def dispatch_next_request_for_agent(store: Any, runner: Any, agent_id: str) -> AuditRequest | None:
    record = _claim_next_queued_scan_for_agent(store, agent_id)
    if record is None:
        return None

    runner.start_scan(record)
    return AuditRequest.from_scan_record(record)


def get_agent_queued_count(store: Any, agent_id: str) -> int:
    if hasattr(store, "queued_count_for_agent"):
        return int(store.queued_count_for_agent(agent_id))
    return len(_queued_scans_for_agent(store, agent_id))


def _get_next_queued_scan_for_agent(store: Any, agent_id: str) -> ScanRecord | None:
    if hasattr(store, "get_next_queued_scan_for_agent"):
        return store.get_next_queued_scan_for_agent(agent_id)

    queued = _queued_scans_for_agent(store, agent_id)
    return queued[0] if queued else None


def _claim_next_queued_scan_for_agent(store: Any, agent_id: str) -> ScanRecord | None:
    if hasattr(store, "claim_next_queued_scan_for_agent"):
        return store.claim_next_queued_scan_for_agent(agent_id)

    if is_agent_busy(store, agent_id):
        return None

    record = _get_next_queued_scan_for_agent(store, agent_id)
    if record is None or not hasattr(store, "update_scan"):
        return None

    return store.update_scan(
        record.scan_id,
        status="running",
        started_at=_utc_now(),
        finished_at=None,
        exit_code=None,
        error_message=None,
    )


def _queued_scans_for_agent(store: Any, agent_id: str) -> list[ScanRecord]:
    normalized_agent_id = str(agent_id or "").strip()
    if not normalized_agent_id or not hasattr(store, "list_scans"):
        return []

    records = list(_iter_scan_records(store.list_scans()))
    queued = [
        record
        for record in records
        if record.agent_id == normalized_agent_id and record.status.strip().lower() == "queued"
    ]
    history_index = build_scan_history_index(records)
    queued.sort(key=lambda record: build_scan_record_priority_key(record, history_index))
    return queued


def _iter_scan_records(items: Iterable[Any]) -> Iterable[ScanRecord]:
    for item in items:
        if isinstance(item, ScanRecord):
            yield item


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


__all__ = [
    "claim_next_queued_request_for_agent",
    "dispatch_next_request_for_agent",
    "get_agent_queued_count",
    "get_next_queued_request_for_agent",
]
