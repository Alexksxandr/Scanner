from __future__ import annotations

import json
import logging
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from web.schemas import ScanRecord
from web.services.result_store import FileScanResultStore
from web.services.scanner_agent_client import ScannerAgentClient, ScannerAgentClientError
from web.services.scanner_config_store import find_scanner_config_for_agent
from web.services.scan_queue import dispatch_next_request_for_agent

logger = logging.getLogger("web.agent_runner")


class ScannerAgentRunner:
    def __init__(
        self,
        *,
        store: FileScanResultStore,
        agent_client: Any | None = None,
        client_factory: Callable[..., Any] | None = None,
        agent_registry: Any | None = None,
        default_agent_base_url: str | None = None,
        scanner_config_path: str | Path | None = None,
        scanner_config_overrides_dir: str | Path | None = None,
        async_mode: bool = True,
        poll_interval_seconds: float = 3.0,
    ) -> None:
        self.store = store
        self.agent_client = agent_client
        self._client_factory_provided = client_factory is not None
        self.client_factory = client_factory or ScannerAgentClient
        self.agent_registry = agent_registry
        self.default_agent_base_url = _optional_text(default_agent_base_url)
        self.scanner_config_path = Path(scanner_config_path).expanduser() if scanner_config_path is not None else None
        self.scanner_config_overrides_dir = (
            Path(scanner_config_overrides_dir).expanduser() if scanner_config_overrides_dir is not None else None
        )
        self.async_mode = async_mode
        self.poll_interval_seconds = poll_interval_seconds
        self._threads: set[threading.Thread] = set()
        self._lock = threading.Lock()

    def start_scan(self, record: ScanRecord) -> ScanRecord:
        if self.async_mode:
            thread = threading.Thread(
                target=self.run_scan,
                args=(record.scan_id,),
                daemon=True,
                name=f"scan-{record.scan_id}",
            )
            with self._lock:
                self._threads.add(thread)
            thread.start()
            return record

        return self.run_scan(record.scan_id)

    def run_scan(self, scan_id: str) -> ScanRecord:
        record = self.store.get_scan(scan_id)
        if record is None:
            raise FileNotFoundError(f"Scan record not found: {scan_id}")

        record = self.store.update_scan(
            scan_id,
            status="running",
            started_at=record.started_at or _utc_now(),
            finished_at=None,
            exit_code=None,
            error_message=None,
        )
        self.store.ensure_log_files(record)
        agent_target = record.agent_base_url or self.default_agent_base_url or "configured scanner-agent"
        self._append_log(record.stdout_log_path, f"Submitting scan {scan_id} to scanner-agent {agent_target}")

        try:
            created = self._client_for_record(record).create_scan_job(
                container=record.container,
                root=record.root,
                host=record.host or None,
                config_path=record.config_path or None,
                config_text=self._read_scanner_config_snapshot(record),
            )
            agent_job_id = str(created.get("job_id") or "").strip()
            if not agent_job_id:
                raise ScannerAgentClientError("Scanner agent did not return job_id")

            agent_status = _normalize_status(created.get("status"))
            status = "running" if agent_status == "queued" else agent_status
            changes: dict[str, Any] = {
                "status": status,
                "agent_job_id": agent_job_id,
                "started_at": record.started_at,
                "finished_at": None,
                "exit_code": None,
                "error_message": None,
            }
            if not record.agent_base_url and self.default_agent_base_url:
                changes["agent_base_url"] = self.default_agent_base_url
            record = self.store.update_scan(
                scan_id,
                **changes,
            )
            self._append_log(record.stdout_log_path, f"Created agent job {agent_job_id} with status {agent_status}")

            while True:
                status_payload = self._client_for_record(record).get_job_status(agent_job_id)
                agent_status = _normalize_status(status_payload.get("status"))
                error_message = _optional_text(status_payload.get("error"))
                started_at = _optional_text(status_payload.get("started_at"))
                finished_at = _optional_text(status_payload.get("finished_at"))

                if agent_status in {"queued", "running"}:
                    record = self.store.update_scan(
                        scan_id,
                        status="running",
                        started_at=started_at or record.started_at,
                        finished_at=None,
                        error_message=None,
                    )
                    self._append_log(record.stdout_log_path, f"Agent job {agent_job_id} status -> {agent_status}")
                    time.sleep(self.poll_interval_seconds)
                    continue

                if agent_status == "finished":
                    record = self.store.update_scan(
                        scan_id,
                        status="running",
                        started_at=started_at or record.started_at,
                        finished_at=None,
                        error_message=None,
                    )
                    self._append_log(record.stdout_log_path, f"Agent job {agent_job_id} status -> finished, fetching result")
                    result_payload = self._client_for_record(record).get_job_result(agent_job_id)
                    result = result_payload.get("result")
                    if not isinstance(result, dict):
                        raise ScannerAgentClientError("Scanner agent result has an unexpected structure")
                    self._write_result_artifacts(record, result)
                    self._download_html_artifact(record, agent_job_id)
                    updated = self.store.update_scan(
                        scan_id,
                        status="finished",
                        started_at=started_at or record.started_at,
                        finished_at=finished_at or _utc_now(),
                        error_message=None,
                    )
                    self._append_log(updated.stdout_log_path, f"Agent job {agent_job_id} finished successfully")
                    self._dispatch_next_for_agent(updated)
                    return updated

                if agent_status == "failed":
                    updated = self.store.update_scan(
                        scan_id,
                        status="failed",
                        started_at=started_at or record.started_at,
                        finished_at=finished_at or _utc_now(),
                        error_message=error_message or "Scanner agent job failed.",
                    )
                    self._append_log(updated.stderr_log_path, updated.error_message or "Scanner agent job failed")
                    self._dispatch_next_for_agent(updated)
                    return updated

        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            logger.warning("Agent-backed scan %s failed: %s", scan_id, message)
            self._append_log(record.stderr_log_path, message)
            updated = self.store.update_scan(
                scan_id,
                status="failed",
                finished_at=_utc_now(),
                error_message=message,
            )
            self._dispatch_next_for_agent(updated)
            return updated
        finally:
            with self._lock:
                current_thread = threading.current_thread()
                self._threads.discard(current_thread)
                self._threads = {thread for thread in self._threads if thread.is_alive()}

    def _write_result_artifacts(self, record: ScanRecord, result: dict[str, Any]) -> None:
        json_path = Path(record.json_report_path or self.store.scan_dir(record.scan_id) / "result.json")
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    def _download_html_artifact(self, record: ScanRecord, agent_job_id: str) -> None:
        target = Path(record.html_report_path or self.store.scan_dir(record.scan_id) / "result.html")
        try:
            client = self._client_for_record(record)
            content = client.get_job_report(agent_job_id)
        except ScannerAgentClientError as exc:
            self._append_log(record.stdout_log_path, f"Agent HTML report is not available via API: {exc}")
            source = self.store.agent_job_html_path(agent_job_id)
            if not source.exists():
                return
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
            self._append_log(record.stdout_log_path, f"Copied HTML report from shared storage to {target}")
            return

        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        self._append_log(record.stdout_log_path, f"Downloaded HTML report to {target}")

    def _client_for_record(self, record: ScanRecord) -> Any:
        base_url = _optional_text(record.agent_base_url) or self.default_agent_base_url
        if base_url:
            if self.agent_client is not None and not self._client_factory_provided:
                client_base_url = _optional_text(getattr(self.agent_client, "base_url", None))
                if client_base_url is None or client_base_url.rstrip("/") == base_url.rstrip("/"):
                    return self.agent_client
            if self.agent_registry is not None and record.agent_id:
                return self.agent_registry.create_client(record.agent_id, base_url=base_url)
            return self.client_factory(base_url)
        if self.agent_client is not None:
            return self.agent_client
        raise ScannerAgentClientError("Scanner agent base URL is missing for this scan.")

    def _read_scanner_config_snapshot(self, record: ScanRecord) -> str | None:
        candidates: list[Path] = []
        if self.scanner_config_path is not None:
            candidates.append(
                find_scanner_config_for_agent(
                    agent_id=record.agent_id,
                    global_path=self.scanner_config_path,
                    overrides_dir=self.scanner_config_overrides_dir or (self.scanner_config_path.parent / "scanner.d"),
                )
            )
        raw_record_config_path = _optional_text(record.config_path)
        if raw_record_config_path:
            candidates.append(Path(raw_record_config_path).expanduser())

        seen: set[str] = set()
        for path in candidates:
            key = str(path)
            if key in seen:
                continue
            seen.add(key)
            try:
                if path.exists() and path.is_file():
                    return path.read_text(encoding="utf-8")
            except Exception as exc:
                raise ScannerAgentClientError(f"Failed to read scanner config snapshot {path}: {exc}") from exc
        return None

    def _dispatch_next_for_agent(self, record: ScanRecord) -> None:
        if not record.agent_id:
            return
        try:
            dispatch_next_request_for_agent(self.store, self, record.agent_id)
        except Exception as exc:
            logger.warning("Failed to dispatch next queued scan for agent %s: %s", record.agent_id, exc)

    @staticmethod
    def _append_log(raw_path: str | None, message: str) -> None:
        if not raw_path:
            return
        path = Path(raw_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(f"[{_utc_now()}] {message}\n")


def _normalize_status(value: Any) -> str:
    status = str(value or "queued").strip().lower()
    if status in {"queued", "running", "finished", "failed"}:
        return status
    if status == "completed":
        return "finished"
    return "failed"


def _optional_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


__all__ = ["ScannerAgentRunner"]
