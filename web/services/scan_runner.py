from __future__ import annotations

import logging
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

from web.schemas import ScanRecord
from web.services.result_store import FileScanResultStore

logger = logging.getLogger("web.scan_runner")


class SubprocessScanRunner:
    def __init__(
        self,
        *,
        store: FileScanResultStore,
        project_root: str | Path,
        python_executable: str | None = None,
        async_mode: bool = True,
    ) -> None:
        self.store = store
        self.project_root = Path(project_root).expanduser().resolve()
        self.python_executable = python_executable or sys.executable
        self.async_mode = async_mode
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
            started_at=_utc_now(),
            finished_at=None,
            exit_code=None,
            error_message=None,
        )
        self.store.ensure_log_files(record)

        stdout_path = Path(record.stdout_log_path or self.store.scan_dir(scan_id) / "stdout.log")
        stderr_path = Path(record.stderr_log_path or self.store.scan_dir(scan_id) / "stderr.log")
        json_output = Path(record.json_report_path or self.store.scan_dir(scan_id) / "result.json")

        command = [
            self.python_executable,
            str(self.project_root / "main.py"),
            "--host",
            record.host,
            "--root",
            record.root,
            "--output",
            str(json_output),
        ]
        if record.config_path:
            command.extend(["--config", record.config_path])

        exit_code = -1
        error_message: str | None = None
        try:
            with stdout_path.open("w", encoding="utf-8") as stdout_fh, stderr_path.open(
                "w",
                encoding="utf-8",
            ) as stderr_fh:
                completed = subprocess.run(
                    command,
                    cwd=str(self.project_root),
                    stdout=stdout_fh,
                    stderr=stderr_fh,
                    text=True,
                    encoding="utf-8",
                )
            exit_code = int(completed.returncode)

            if exit_code == 0 and json_output.exists():
                status = "completed"
            elif exit_code == 0:
                status = "failed"
                error_message = "Scanner completed without creating a JSON report."
            else:
                status = "failed"
                error_message = _read_log_error(stderr_path) or f"Scanner exited with code {exit_code}."
        except Exception as exc:
            status = "failed"
            error_message = f"Failed to launch scanner subprocess: {type(exc).__name__}: {exc}"
            logger.warning(error_message)

        updated = self.store.update_scan(
            scan_id,
            status=status,
            finished_at=_utc_now(),
            exit_code=exit_code if exit_code >= 0 else None,
            error_message=error_message,
        )

        with self._lock:
            current_thread = threading.current_thread()
            self._threads.discard(current_thread)
            self._threads = {thread for thread in self._threads if thread.is_alive()}

        return updated


def _read_log_error(stderr_path: Path, *, max_chars: int = 2000) -> str | None:
    try:
        text = stderr_path.read_text(encoding="utf-8", errors="replace").strip()
    except Exception:
        return None
    if not text:
        return None
    if len(text) <= max_chars:
        return text
    return text[-max_chars:]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


__all__ = ["SubprocessScanRunner"]
