from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from web.schemas import ResultSummary, ScanRecord

router = APIRouter()


@router.get("/")
async def dashboard(request: Request):
    store = request.app.state.store
    loader = request.app.state.loader
    records = store.list_scans()
    recent = [_scan_view(record, loader.load_summary(record)) for record in records[:5]]
    stats = {
        "total": len(records),
        "pending": sum(1 for record in records if record.status == "pending"),
        "running": sum(1 for record in records if record.status == "running"),
        "completed": sum(1 for record in records if record.status == "completed"),
        "failed": sum(1 for record in records if record.status == "failed"),
    }
    return request.app.state.templates.TemplateResponse(
        request,
        "index.html",
        {
            "page_title": "CMS Security Scanner",
            "stats": stats,
            "recent_scans": recent,
        },
    )


@router.get("/scans")
async def scan_list(request: Request):
    store = request.app.state.store
    loader = request.app.state.loader
    scans = [_scan_view(record, loader.load_summary(record)) for record in store.list_scans()]
    return request.app.state.templates.TemplateResponse(
        request,
        "scan_list.html",
        {
            "page_title": "All scans",
            "scans": scans,
        },
    )


@router.get("/scans/new")
async def scan_launch_form(request: Request):
    default_config = str((request.app.state.project_root / "config" / "scanner.yml").resolve())
    return request.app.state.templates.TemplateResponse(
        request,
        "scan_launch.html",
        {
            "page_title": "Launch scan",
            "defaults": {
                "host": "",
                "root": "",
                "label": "",
                "config_path": default_config,
            },
            "error": None,
        },
    )


@router.post("/scans")
async def create_scan(request: Request):
    form = await _parse_form(request)
    host = form.get("host", "").strip()
    root = form.get("root", "").strip()
    label = form.get("label", "").strip()
    config_path = form.get("config_path", "").strip() or str(
        (request.app.state.project_root / "config" / "scanner.yml").resolve()
    )

    if not host or not root:
        return request.app.state.templates.TemplateResponse(
            request,
            "scan_launch.html",
            {
                "page_title": "Launch scan",
                "defaults": {
                    "host": host,
                    "root": root,
                    "label": label,
                    "config_path": config_path,
                },
                "error": "Host and root are required to start a scan.",
            },
            status_code=400,
        )

    record = request.app.state.store.create_scan(
        host=host,
        root=root,
        config_path=config_path,
        label=label or None,
    )
    request.app.state.runner.start_scan(record)
    return RedirectResponse(
        url=request.url_for("scan_detail", scan_id=record.scan_id),
        status_code=303,
    )


@router.get("/scans/{scan_id}", name="scan_detail")
async def scan_detail(request: Request, scan_id: str):
    store = request.app.state.store
    loader = request.app.state.loader
    record = store.get_scan(scan_id)
    if record is None:
        return request.app.state.templates.TemplateResponse(
            request,
            "scan_detail.html",
            {
                "page_title": "Scan not found",
                "scan": None,
                "summary": None,
                "stderr_excerpt": None,
                "stdout_excerpt": None,
                "not_found": True,
            },
            status_code=404,
        )

    summary = loader.load_summary(record)
    return request.app.state.templates.TemplateResponse(
        request,
        "scan_detail.html",
        {
            "page_title": f"Scan {scan_id}",
            "scan": _scan_view(record, summary),
            "summary": summary,
            "stderr_excerpt": loader.log_excerpt(record, stream="stderr"),
            "stdout_excerpt": loader.log_excerpt(record, stream="stdout"),
            "not_found": False,
        },
    )


async def _parse_form(request: Request) -> dict[str, str]:
    body = (await request.body()).decode("utf-8", errors="replace")
    parsed = parse_qs(body, keep_blank_values=True)
    return {key: values[-1] if values else "" for key, values in parsed.items()}


def _scan_view(record: ScanRecord, summary: ResultSummary) -> dict[str, Any]:
    html_available = _path_exists(record.html_report_path)
    json_available = _path_exists(record.json_report_path)
    return {
        "scan_id": record.scan_id,
        "label": record.label,
        "host": record.host,
        "root": record.root,
        "config_path": record.config_path,
        "created_at": record.created_at,
        "started_at": record.started_at,
        "finished_at": record.finished_at,
        "duration": _duration_text(record.started_at, record.finished_at),
        "status": record.status,
        "status_label": record.status.title(),
        "status_class": _status_class(record.status),
        "exit_code": record.exit_code,
        "error_message": record.error_message,
        "html_available": html_available,
        "json_available": json_available,
        "summary_available": summary.available,
        "findings_total": summary.findings_total if summary.available else None,
        "all_findings_total": summary.all_findings_total if summary.available else None,
        "summary_findings_count": summary.summary_findings_count if summary.available else None,
        "instances_count": summary.instances_count if summary.available else None,
        "severity_counts": summary.severity_counts if summary.available else {},
        "kind_counts": summary.kind_counts if summary.available else {},
        "summary_error": summary.error,
    }


def _status_class(status: str) -> str:
    normalized = status.strip().lower()
    if normalized == "completed":
        return "status-completed"
    if normalized == "running":
        return "status-running"
    if normalized == "failed":
        return "status-failed"
    return "status-pending"


def _duration_text(started_at: str | None, finished_at: str | None) -> str | None:
    if not started_at or not finished_at:
        return None
    try:
        started = datetime.fromisoformat(started_at)
        finished = datetime.fromisoformat(finished_at)
    except Exception:
        return None

    total_seconds = max(int((finished - started).total_seconds()), 0)
    minutes, seconds = divmod(total_seconds, 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}h {minutes}m {seconds}s"
    if minutes:
        return f"{minutes}m {seconds}s"
    return f"{seconds}s"


def _path_exists(raw_path: str | None) -> bool:
    if not raw_path:
        return False
    return Path(raw_path).exists()


__all__ = ["router"]
