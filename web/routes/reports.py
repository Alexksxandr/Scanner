from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, Response

from web.schemas import ScanRecord
from web.services.agent_registry import AgentRegistryError
from web.services.scanner_agent_client import ScannerAgentClientError

router = APIRouter()


@router.get("/scans/{scan_id}/report")
async def scan_report(request: Request, scan_id: str):
    record = request.app.state.store.get_scan(scan_id)
    report_path = request.app.state.store.resolve_html_report_path(record)
    if record is None:
        raise HTTPException(status_code=404, detail="HTML report is not available for this scan.")
    if report_path is not None:
        return FileResponse(report_path, media_type="text/html; charset=utf-8")

    agent_job_id = str(getattr(record, "agent_job_id", None) or "").strip()
    if not agent_job_id:
        raise HTTPException(status_code=404, detail="HTML report is not available for this scan.")

    try:
        client = _agent_client_for_record(request, record)
        content = client.get_job_report(agent_job_id)
    except AgentRegistryError as exc:
        raise HTTPException(status_code=502, detail=f"Scanner agent is misconfigured: {exc}") from exc
    except ScannerAgentClientError as exc:
        if exc.status_code == 404:
            raise HTTPException(status_code=404, detail="HTML report is not available for this scan.") from exc
        if exc.status_code == 409:
            raise HTTPException(status_code=409, detail="Scan job is not finished yet.") from exc
        raise HTTPException(status_code=502, detail=f"Failed to fetch HTML report from scanner-agent: {exc}") from exc

    return Response(content=content, media_type="text/html; charset=utf-8")


@router.get("/scans/{scan_id}/json")
async def scan_json(request: Request, scan_id: str):
    record = request.app.state.store.get_scan(scan_id)
    json_path = _existing_path(record.json_report_path if record else None)
    if record is None or json_path is None:
        raise HTTPException(status_code=404, detail="JSON report is not available for this scan.")
    return FileResponse(json_path, media_type="application/json", filename=f"{scan_id}.json")


def _existing_path(raw_path: str | None) -> Path | None:
    if not raw_path:
        return None
    path = Path(raw_path)
    if not path.exists():
        return None
    return path


def _agent_client_for_record(request: Request, record: ScanRecord):
    base_url = str(record.agent_base_url or "").strip()
    if base_url:
        if record.agent_id:
            return request.app.state.agent_registry.create_client(record.agent_id, base_url=base_url)
        return request.app.state.agent_client_factory(base_url)
    return request.app.state.agent_client


__all__ = ["router"]
