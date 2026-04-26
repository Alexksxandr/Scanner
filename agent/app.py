from __future__ import annotations

import hmac
import logging
import os
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse

from agent.models import JobResultResponse, JobStatusResponse, ScanCreatedResponse, ScanRequest
from agent.service import ScannerAgentService

logger = logging.getLogger("agent.app")
TOKEN_HEADER = "X-Scanner-Agent-Token"


def create_app(
    *,
    service: ScannerAgentService | None = None,
    jobs_root: str | Path | None = None,
    agent_token: str | None = None,
) -> FastAPI:
    resolved_service = service or ScannerAgentService(jobs_root=jobs_root)
    startup_token = _resolve_agent_token(agent_token)
    if not startup_token:
        logger.warning("SCANNER_AGENT_TOKEN is not configured; scanner-agent API is running without authentication")

    app = FastAPI(title="Scanner Agent")
    app.state.agent_service = resolved_service
    app.state.agent_token = startup_token

    def require_agent_token(
        provided_token: str | None = Header(default=None, alias=TOKEN_HEADER),
    ) -> None:
        expected_token = _resolve_agent_token(agent_token)
        if not expected_token:
            return
        if provided_token is None or not provided_token.strip():
            raise HTTPException(status_code=401, detail="Missing scanner agent token")
        if not hmac.compare_digest(provided_token, expected_token):
            raise HTTPException(status_code=403, detail="Invalid scanner agent token")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/scan", response_model=ScanCreatedResponse)
    def create_scan_job(request: ScanRequest, _auth: None = Depends(require_agent_token)) -> dict[str, str]:
        job = app.state.agent_service.submit_scan(request)
        return {"job_id": job.job_id, "status": "queued"}

    @app.get("/jobs/{job_id}", response_model=JobStatusResponse)
    def get_job(job_id: str, _auth: None = Depends(require_agent_token)) -> dict[str, object]:
        job = app.state.agent_service.get_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="job not found")
        return job.to_status_dict()

    @app.get("/jobs/{job_id}/result", response_model=JobResultResponse)
    def get_job_result(job_id: str, _auth: None = Depends(require_agent_token)) -> dict[str, object]:
        job = app.state.agent_service.get_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="job not found")
        if job.status != "finished":
            raise HTTPException(
                status_code=409,
                detail={"job_id": job.job_id, "status": job.status, "error": job.error},
            )
        return {"job_id": job.job_id, "status": "finished", "result": job.result or {}}

    @app.get("/jobs/{job_id}/report/html", include_in_schema=False)
    @app.get("/jobs/{job_id}/report")
    def get_job_report(job_id: str, _auth: None = Depends(require_agent_token)) -> FileResponse:
        job = app.state.agent_service.get_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="job not found")
        if job.status != "finished":
            raise HTTPException(
                status_code=409,
                detail={"job_id": job.job_id, "status": job.status, "error": job.error},
            )

        html_path = str(getattr(job, "html_report_path", None) or "").strip()
        if not html_path:
            raise HTTPException(status_code=404, detail="HTML report is not available for this job.")

        path = Path(html_path)
        if not path.exists() or not path.is_file():
            raise HTTPException(status_code=404, detail="HTML report is not available for this job.")

        return FileResponse(path, media_type="text/html; charset=utf-8", filename=f"{job.job_id}.html")

    return app


def _resolve_agent_token(agent_token: str | None) -> str | None:
    raw_token = agent_token if agent_token is not None else os.environ.get("SCANNER_AGENT_TOKEN")
    if raw_token is None:
        return None
    token = raw_token.strip()
    return token or None


app = create_app()


__all__ = ["app", "create_app"]
