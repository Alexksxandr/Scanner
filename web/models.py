from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from web.schemas import ScanRecord

AuditRequestStatus = Literal["queued", "running", "completed", "failed", "cancelled"]


@dataclass(frozen=True)
class AuditRequest:
    id: str
    agent_id: str
    cms_container_id: str
    status: AuditRequestStatus
    created_at: str
    started_at: str | None = None
    finished_at: str | None = None

    @classmethod
    def from_scan_record(cls, record: ScanRecord) -> "AuditRequest":
        return cls(
            id=record.scan_id,
            agent_id=record.agent_id or "",
            cms_container_id=record.container,
            status=_audit_request_status(record.status),
            created_at=record.created_at,
            started_at=record.started_at,
            finished_at=record.finished_at,
        )


def _audit_request_status(status: str) -> AuditRequestStatus:
    normalized = status.strip().lower()
    if normalized == "finished":
        return "completed"
    if normalized in {"queued", "running", "completed", "failed", "cancelled"}:
        return normalized
    return "queued"


__all__ = ["AuditRequest", "AuditRequestStatus"]
