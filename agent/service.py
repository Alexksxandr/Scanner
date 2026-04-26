from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Callable

from agent.job_store import InMemoryJobStore, ScanJob
from agent.models import ScanRequest
from core.models import Result
from core.scan_service import build_scan_report, run_scan, write_scan_reports

logger = logging.getLogger("agent.service")


RunScanFunc = Callable[..., Result]


class ScannerAgentService:
    def __init__(
        self,
        *,
        store: InMemoryJobStore | None = None,
        jobs_root: str | Path | None = None,
        run_scan_func: RunScanFunc = run_scan,
        run_in_background: bool = True,
        write_reports: bool = True,
    ) -> None:
        self.store = store or InMemoryJobStore()
        self.jobs_root = Path(jobs_root).expanduser() if jobs_root is not None else self._default_jobs_root()
        self.run_scan_func = run_scan_func
        self.run_in_background = run_in_background
        self.write_reports = write_reports

    @staticmethod
    def _default_jobs_root() -> Path:
        return Path(__file__).resolve().parents[1] / "runtime" / "jobs"

    def submit_scan(self, request: ScanRequest) -> ScanJob:
        payload = _model_to_dict(request)
        job = self.store.create(payload)

        if self.run_in_background:
            worker = threading.Thread(target=self.run_job, args=(job.job_id,), daemon=True)
            worker.start()
        else:
            self.run_job(job.job_id)

        return job

    def get_job(self, job_id: str) -> ScanJob | None:
        return self.store.get(job_id)

    def run_job(self, job_id: str) -> None:
        job = self.store.mark_running(job_id)
        if job is None:
            return

        try:
            config_path = self._prepare_job_config(job_id, job.payload)
            result = self.run_scan_func(
                host=job.payload.get("host"),
                root=job.payload["root"],
                container=job.payload["container"],
                config_path=config_path,
            )
            report = build_scan_report(result)
            report_path: str | None = None
            html_report_path: str | None = None

            if self.write_reports:
                output_path = self.jobs_root / job_id / "report.json"
                paths = write_scan_reports(result, output_path)
                report_path = str(paths.json_output_path)
                html_report_path = str(paths.html_output_path) if paths.html_output_path else None

            self.store.mark_finished(
                job_id,
                result=report,
                report_path=report_path,
                html_report_path=html_report_path,
            )
        except Exception as exc:
            logger.exception("Scan job %s failed", job_id)
            self.store.mark_failed(job_id, f"{type(exc).__name__}: {exc}")

    def _prepare_job_config(self, job_id: str, payload: dict[str, object]) -> object:
        config_text = _optional_text(payload.get("config_text"))
        if config_text is None:
            return payload.get("config_path")

        config_path = self.jobs_root / job_id / "scanner.yml"
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text(config_text, encoding="utf-8")
        return str(config_path)


def _model_to_dict(model: ScanRequest) -> dict[str, object]:
    dump = getattr(model, "model_dump", None)
    if callable(dump):
        return dump()
    return model.dict()


def _optional_text(value: object) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text if text.strip() else None


__all__ = ["ScannerAgentService"]
