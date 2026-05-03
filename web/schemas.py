from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace
from typing import Any

SCAN_STATUSES: tuple[str, ...] = ("queued", "running", "finished", "failed", "completed", "cancelled", "pending")


@dataclass(frozen=True)
class ScanRecord:
    scan_id: str
    container: str
    host: str
    root: str
    config_path: str
    created_at: str
    status: str
    label: str | None = None
    agent_id: str | None = None
    agent_name: str | None = None
    agent_base_url: str | None = None
    agent_job_id: str | None = None
    started_at: str | None = None
    finished_at: str | None = None
    exit_code: int | None = None
    error_message: str | None = None
    json_report_path: str | None = None
    html_report_path: str | None = None
    stdout_log_path: str | None = None
    stderr_log_path: str | None = None

    def to_json(self) -> dict[str, Any]:
        return asdict(self)

    def with_updates(self, **changes: Any) -> "ScanRecord":
        return replace(self, **changes)

    @classmethod
    def from_json(cls, payload: dict[str, Any]) -> "ScanRecord":
        return cls(
            scan_id=str(payload.get("scan_id", "")),
            container=str(payload.get("container", "")),
            host=str(payload.get("host", "")),
            root=str(payload.get("root", "")),
            config_path=str(payload.get("config_path", "")),
            created_at=str(payload.get("created_at", "")),
            status=str(payload.get("status", "queued") or "queued"),
            label=_optional_str(payload.get("label")),
            agent_id=_optional_str(payload.get("agent_id")),
            agent_name=_optional_str(payload.get("agent_name")),
            agent_base_url=_optional_str(payload.get("agent_base_url")),
            agent_job_id=_optional_str(payload.get("agent_job_id")),
            started_at=_optional_str(payload.get("started_at")),
            finished_at=_optional_str(payload.get("finished_at")),
            exit_code=_optional_int(payload.get("exit_code")),
            error_message=_optional_str(payload.get("error_message")),
            json_report_path=_optional_str(payload.get("json_report_path")),
            html_report_path=_optional_str(payload.get("html_report_path")),
            stdout_log_path=_optional_str(payload.get("stdout_log_path")),
            stderr_log_path=_optional_str(payload.get("stderr_log_path")),
        )


@dataclass(frozen=True)
class ResultSummary:
    available: bool
    error: str | None = None
    result_status: str | None = None
    target_mode: str | None = None
    result_host: str | None = None
    result_root: str | None = None
    findings_total: int = 0
    all_findings_total: int = 0
    summary_findings_count: int = 0
    instances_count: int = 0
    severity_counts: dict[str, int] = field(default_factory=dict)
    kind_counts: dict[str, int] = field(default_factory=dict)
    top_rules: list[dict[str, Any]] = field(default_factory=list)
    instances: list[dict[str, Any]] = field(default_factory=list)
    recent_findings: list[dict[str, Any]] = field(default_factory=list)
    summary_findings: list[dict[str, Any]] = field(default_factory=list)
    raw_json: str | None = None


def _optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _optional_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except Exception:
        return None


__all__ = ["ResultSummary", "SCAN_STATUSES", "ScanRecord"]
