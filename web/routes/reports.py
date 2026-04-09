from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse

router = APIRouter()


@router.get("/scans/{scan_id}/report")
async def scan_report(request: Request, scan_id: str):
    record = request.app.state.store.get_scan(scan_id)
    report_path = _existing_path(record.html_report_path if record else None)
    if record is None or report_path is None:
        raise HTTPException(status_code=404, detail="HTML report is not available for this scan.")
    return FileResponse(report_path, media_type="text/html; charset=utf-8")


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


__all__ = ["router"]
