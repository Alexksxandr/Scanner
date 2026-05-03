from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

from web.models import AuditRequest
from web.schemas import ScanRecord


def get_agent_current_request(source: Any, agent_id: str) -> AuditRequest | None:
    normalized_agent_id = _normalize_agent_id(agent_id)
    if not normalized_agent_id:
        return None

    for request in _iter_audit_requests(source):
        if request.agent_id == normalized_agent_id and request.status == "running":
            return request
    return None


def is_agent_busy(source: Any, agent_id: str) -> bool:
    return get_agent_current_request(source, agent_id) is not None


def create_scan_request(
    store: Any,
    *,
    agent_id: str,
    cms_container_id: str,
    host: str,
    root: str,
    config_path: str,
    label: str | None = None,
    agent_name: str | None = None,
    agent_base_url: str | None = None,
    created_at: str | None = None,
) -> ScanRecord:
    if hasattr(store, "create_scan_for_agent"):
        return store.create_scan_for_agent(
            container=cms_container_id,
            host=host,
            root=root,
            config_path=config_path,
            label=label,
            agent_id=agent_id,
            agent_name=agent_name,
            agent_base_url=agent_base_url,
            created_at=created_at,
        )

    agent_busy = is_agent_busy(store, agent_id)
    return store.create_scan(
        container=cms_container_id,
        host=host,
        root=root,
        config_path=config_path,
        label=label,
        agent_id=agent_id,
        agent_name=agent_name,
        agent_base_url=agent_base_url,
        status="queued" if agent_busy else "running",
        started_at=None if agent_busy else _utc_now(),
        created_at=created_at,
    )


def create_audit_request(
    store: Any,
    *,
    agent_id: str,
    cms_container_id: str,
    host: str = "",
    root: str = "",
    config_path: str = "",
    label: str | None = None,
    agent_name: str | None = None,
    agent_base_url: str | None = None,
    created_at: str | None = None,
) -> AuditRequest:
    record = create_scan_request(
        store,
        agent_id=agent_id,
        cms_container_id=cms_container_id,
        host=host,
        root=root,
        config_path=config_path,
        label=label,
        agent_name=agent_name,
        agent_base_url=agent_base_url,
        created_at=created_at,
    )
    return AuditRequest.from_scan_record(record)


def _iter_audit_requests(source: Any) -> Iterable[AuditRequest]:
    if hasattr(source, "list_scans"):
        for record in source.list_scans():
            yield _to_audit_request(record)
        return

    if isinstance(source, Iterable) and not isinstance(source, (str, bytes, dict)):
        for item in source:
            yield _to_audit_request(item)


def _to_audit_request(item: Any) -> AuditRequest:
    if isinstance(item, AuditRequest):
        return item
    if isinstance(item, ScanRecord):
        return AuditRequest.from_scan_record(item)
    return AuditRequest(
        id=str(getattr(item, "id", getattr(item, "scan_id", ""))),
        agent_id=_normalize_agent_id(getattr(item, "agent_id", "")),
        cms_container_id=str(getattr(item, "cms_container_id", getattr(item, "container", ""))),
        status=_audit_status(getattr(item, "status", "queued")),
        created_at=str(getattr(item, "created_at", "")),
        started_at=_optional_text(getattr(item, "started_at", None)),
        finished_at=_optional_text(getattr(item, "finished_at", None)),
    )


def _audit_status(value: Any) -> str:
    normalized = str(value or "queued").strip().lower()
    if normalized == "finished":
        return "completed"
    if normalized in {"queued", "running", "completed", "failed", "cancelled"}:
        return normalized
    return "queued"


def _normalize_agent_id(agent_id: Any) -> str:
    return str(agent_id or "").strip()


def _optional_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


__all__ = [
    "create_audit_request",
    "create_scan_request",
    "get_agent_current_request",
    "is_agent_busy",
]
