from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from web.services.schedules import FileScheduleStore, enqueue_scheduled_scans_for_slot

logger = logging.getLogger("web.schedule_runner")


class ScheduleRunner:
    def __init__(
        self,
        *,
        schedule_store: FileScheduleStore,
        scan_store: Any,
        runner: Any,
        agent_registry: Any,
        scanner_config_path: str | Path,
        interval_seconds: float = 60.0,
    ) -> None:
        self.schedule_store = schedule_store
        self.scan_store = scan_store
        self.runner = runner
        self.agent_registry = agent_registry
        self.scanner_config_path = Path(scanner_config_path)
        self.interval_seconds = interval_seconds
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                daemon=True,
                name="schedule-runner",
            )
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

    def run_once(self, current_datetime: datetime | None = None) -> list[Any]:
        now = current_datetime or datetime.now(timezone.utc)
        return enqueue_scheduled_scans_for_slot(
            schedule_store=self.schedule_store,
            scan_store=self.scan_store,
            runner=self.runner,
            agent_registry=self.agent_registry,
            current_datetime=now,
            scanner_config_path=self.scanner_config_path,
        )

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.run_once()
            except Exception as exc:
                logger.warning("Scheduled scan check failed: %s", exc)
            self._stop_event.wait(self.interval_seconds)


__all__ = ["ScheduleRunner"]
