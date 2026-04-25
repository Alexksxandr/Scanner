from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Literal
from uuid import uuid4

JobStatus = Literal["queued", "running", "finished", "failed"]


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class ScanJob:
    job_id: str
    payload: dict[str, Any]
    status: JobStatus = "queued"
    created_at: datetime = field(default_factory=_now)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    error: str | None = None
    result: dict[str, Any] | None = None
    report_path: str | None = None
    html_report_path: str | None = None

    def to_status_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "status": self.status,
            "created_at": self.created_at.isoformat(),
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "error": self.error,
            "report_path": self.report_path,
            "html_path": self.html_report_path,
        }


class InMemoryJobStore:
    def __init__(self) -> None:
        self._jobs: dict[str, ScanJob] = {}
        self._lock = Lock()

    def create(self, payload: dict[str, Any]) -> ScanJob:
        job = ScanJob(job_id=str(uuid4()), payload=dict(payload))
        with self._lock:
            self._jobs[job.job_id] = job
        return job

    def get(self, job_id: str) -> ScanJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def mark_running(self, job_id: str) -> ScanJob | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            job.status = "running"
            job.started_at = _now()
            job.error = None
            return job

    def mark_finished(
        self,
        job_id: str,
        *,
        result: dict[str, Any],
        report_path: str | None = None,
        html_report_path: str | None = None,
    ) -> ScanJob | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            job.status = "finished"
            job.finished_at = _now()
            job.error = None
            job.result = result
            job.report_path = report_path
            job.html_report_path = html_report_path
            return job

    def mark_failed(self, job_id: str, error: str) -> ScanJob | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            job.status = "failed"
            job.finished_at = _now()
            job.error = error
            return job


__all__ = ["InMemoryJobStore", "JobStatus", "ScanJob"]
