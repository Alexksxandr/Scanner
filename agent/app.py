from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException

from agent.models import JobResultResponse, JobStatusResponse, ScanCreatedResponse, ScanRequest
from agent.service import ScannerAgentService


def create_app(*, service: ScannerAgentService | None = None, jobs_root: str | Path | None = None) -> FastAPI:
    resolved_service = service or ScannerAgentService(jobs_root=jobs_root)
    app = FastAPI(title="Scanner Agent")
    app.state.agent_service = resolved_service

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/scan", response_model=ScanCreatedResponse)
    def create_scan_job(request: ScanRequest) -> dict[str, str]:
        job = app.state.agent_service.submit_scan(request)
        return {"job_id": job.job_id, "status": "queued"}

    @app.get("/jobs/{job_id}", response_model=JobStatusResponse)
    def get_job(job_id: str) -> dict[str, object]:
        job = app.state.agent_service.get_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="job not found")
        return job.to_status_dict()

    @app.get("/jobs/{job_id}/result", response_model=JobResultResponse)
    def get_job_result(job_id: str) -> dict[str, object]:
        job = app.state.agent_service.get_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="job not found")
        if job.status != "finished":
            raise HTTPException(
                status_code=409,
                detail={"job_id": job.job_id, "status": job.status, "error": job.error},
            )
        return {"job_id": job.job_id, "status": "finished", "result": job.result or {}}

    return app


app = create_app()


__all__ = ["app", "create_app"]
