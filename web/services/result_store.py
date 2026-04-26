from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from secrets import token_hex
from typing import Any

from web.schemas import ScanRecord


class FileScanResultStore:
    def __init__(self, base_dir: str | Path) -> None:
        self.base_dir = Path(base_dir).expanduser()
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def create_scan(
        self,
        *,
        container: str,
        host: str,
        root: str,
        config_path: str,
        label: str | None = None,
        agent_id: str | None = None,
        agent_name: str | None = None,
        agent_base_url: str | None = None,
    ) -> ScanRecord:
        scan_id = self._generate_scan_id()
        scan_dir = self.scan_dir(scan_id)
        scan_dir.mkdir(parents=True, exist_ok=True)

        record = ScanRecord(
            scan_id=scan_id,
            container=container.strip(),
            host=host.strip(),
            root=root.strip(),
            config_path=config_path.strip(),
            label=_optional_text(label),
            agent_id=_optional_text(agent_id),
            agent_name=_optional_text(agent_name),
            agent_base_url=_optional_text(agent_base_url),
            created_at=_utc_now(),
            status="queued",
            json_report_path=str(scan_dir / "result.json"),
            html_report_path=str(scan_dir / "result.html"),
            stdout_log_path=str(scan_dir / "stdout.log"),
            stderr_log_path=str(scan_dir / "stderr.log"),
        )
        self.save_scan(record)
        self.ensure_log_files(record)
        return record

    def save_scan(self, record: ScanRecord) -> ScanRecord:
        with self._lock:
            self._write_json(self.meta_path(record.scan_id), record.to_json())
        return record

    def update_scan(self, scan_id: str, **changes: Any) -> ScanRecord:
        with self._lock:
            current = self.get_scan(scan_id)
            if current is None:
                raise FileNotFoundError(f"Scan record not found: {scan_id}")
            updated = current.with_updates(**changes)
            self._write_json(self.meta_path(scan_id), updated.to_json())
            return updated

    def get_scan(self, scan_id: str) -> ScanRecord | None:
        meta_path = self.meta_path(scan_id)
        if not meta_path.exists():
            return None

        try:
            payload = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            return None
        if not isinstance(payload, dict):
            return None
        return ScanRecord.from_json(payload)

    def list_scans(self) -> list[ScanRecord]:
        records: list[ScanRecord] = []
        for meta_path in self.base_dir.glob("*/meta.json"):
            try:
                payload = json.loads(meta_path.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(payload, dict):
                continue
            try:
                records.append(ScanRecord.from_json(payload))
            except Exception:
                continue

        records.sort(key=lambda item: item.created_at, reverse=True)
        return records

    def scan_dir(self, scan_id: str) -> Path:
        return self.base_dir / scan_id

    def meta_path(self, scan_id: str) -> Path:
        return self.scan_dir(scan_id) / "meta.json"

    def jobs_dir(self) -> Path:
        return self.base_dir.parent / "jobs"

    def agent_job_dir(self, job_id: str) -> Path:
        return self.jobs_dir() / job_id

    def agent_job_html_path(self, job_id: str) -> Path:
        return self.agent_job_dir(job_id) / "report.html"

    def resolve_html_report_path(self, record: ScanRecord | None) -> Path | None:
        if record is None:
            return None

        candidates: list[Path] = []
        if record.html_report_path:
            candidates.append(Path(record.html_report_path))
        if record.agent_job_id:
            candidates.append(self.agent_job_html_path(record.agent_job_id))

        for path in candidates:
            if path.exists():
                return path
        return None

    def ensure_log_files(self, record: ScanRecord) -> None:
        for attr_name in ("stdout_log_path", "stderr_log_path"):
            raw_path = getattr(record, attr_name)
            if not raw_path:
                continue
            path = Path(raw_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch(exist_ok=True)

    def _write_json(self, path: Path, payload: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = path.with_suffix(f"{path.suffix}.tmp")
        temp_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        temp_path.replace(path)

    def _generate_scan_id(self) -> str:
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        return f"{timestamp}-{token_hex(4)}"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _optional_text(value: str | None) -> str | None:
    if value is None:
        return None
    text = value.strip()
    return text or None


__all__ = ["FileScanResultStore"]
