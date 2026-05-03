from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from web.schemas import ResultSummary, ScanRecord
from web.services.agent_busy import create_scan_request
from web.services.agent_registry import AgentConfig, AgentHealth, AgentRegistryError

router = APIRouter()


@router.get("/")
async def dashboard(request: Request):
    store = request.app.state.store
    loader = request.app.state.loader
    records = store.list_scans()
    recent = [_scan_view(record, loader.load_summary(record), store) for record in records[:6]]
    stats = {
        "total": len(records),
        "queued": sum(1 for record in records if record.status == "queued"),
        "running": sum(1 for record in records if record.status == "running"),
        "finished": sum(1 for record in records if record.status in {"finished", "completed"}),
        "failed": sum(1 for record in records if record.status == "failed"),
    }
    agents = _agents_view(request.app.state.agent_registry.all())
    return request.app.state.templates.TemplateResponse(
        request,
        "index.html",
        {
            "page_title": "CMS Security Scanner",
            "stats": stats,
            "recent_scans": recent,
            "agents": agents,
            "agents_count": len(agents),
        },
    )


@router.get("/scans")
async def scan_list(request: Request):
    store = request.app.state.store
    loader = request.app.state.loader
    scans = [_scan_view(record, loader.load_summary(record), store) for record in store.list_scans()]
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
    default_config = str(Path(request.app.state.scanner_config_path).resolve())
    default_agent = request.app.state.agent_registry.default_agent()
    return request.app.state.templates.TemplateResponse(
        request,
        "scan_launch.html",
        _scan_form_context(
            request,
            defaults={
                "agent_id": default_agent.id,
                "container": "moodle",
                "host": "",
                "root": "/bitnami/moodle",
                "label": "",
                "config_path": default_config,
            },
        ),
    )


@router.post("/scans")
async def create_scan(request: Request):
    form = await _parse_form(request)
    container = form.get("container", "").strip()
    host = form.get("host", "").strip()
    root = form.get("root", "").strip()
    label = form.get("label", "").strip()
    agent_id = form.get("agent_id", "").strip() or request.app.state.agent_registry.default_agent().id
    config_path = form.get("config_path", "").strip() or str(Path(request.app.state.scanner_config_path).resolve())
    defaults = {
        "agent_id": agent_id,
        "container": container,
        "host": host,
        "root": root,
        "label": label,
        "config_path": config_path,
    }

    try:
        agent = request.app.state.agent_registry.get_agent(agent_id)
    except AgentRegistryError as exc:
        return request.app.state.templates.TemplateResponse(
            request,
            "scan_launch.html",
            _scan_form_context(request, defaults=defaults, error=str(exc)),
            status_code=400,
        )

    if not container or not root:
        return request.app.state.templates.TemplateResponse(
            request,
            "scan_launch.html",
            _scan_form_context(
                request,
                defaults=defaults,
                error="Container and root are required to start a scan.",
            ),
            status_code=400,
        )

    agent_health = request.app.state.agent_registry.health(agent.id)
    if not agent_health.available:
        is_misconfigured = agent_health.status == "misconfigured"
        return request.app.state.templates.TemplateResponse(
            request,
            "scan_launch.html",
            _scan_form_context(
                request,
                defaults=defaults,
                error=(
                    agent_health.error
                    if is_misconfigured
                    else f"Scanner-agent is unavailable: Could not connect to agent {agent.name}: {agent_health.error or agent_health.status}"
                ),
                selected_agent_health=agent_health,
            ),
            status_code=400 if is_misconfigured else 502,
        )

    record = create_scan_request(
        request.app.state.store,
        cms_container_id=container,
        host=host,
        root=root,
        config_path=config_path,
        label=label or None,
        agent_id=agent.id,
        agent_name=agent.name,
        agent_base_url=agent.base_url,
    )
    if record.status == "running":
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
            "scan": _scan_view(record, summary, store),
            "summary": summary,
            "stderr_excerpt": loader.log_excerpt(record, stream="stderr"),
            "stdout_excerpt": loader.log_excerpt(record, stream="stdout"),
            "not_found": False,
            "refresh_interval_ms": 3000,
        },
    )


async def _parse_form(request: Request) -> dict[str, str]:
    body = (await request.body()).decode("utf-8", errors="replace")
    parsed = parse_qs(body, keep_blank_values=True)
    return {key: values[-1] if values else "" for key, values in parsed.items()}


def _scan_view(record: ScanRecord, summary: ResultSummary, store) -> dict[str, Any]:
    html_available = store.resolve_html_report_path(record) is not None or bool(
        record.agent_job_id and record.status in {"finished", "completed"}
    )
    json_available = _path_exists(record.json_report_path)
    return {
        "scan_id": record.scan_id,
        "agent_id": record.agent_id,
        "agent_name": record.agent_name,
        "agent_base_url": record.agent_base_url,
        "agent_display": record.agent_name or record.agent_id or "Legacy default agent",
        "agent_job_id": record.agent_job_id,
        "label": record.label,
        "container": record.container,
        "host": record.host,
        "root": record.root,
        "config_path": record.config_path,
        "created_at": record.created_at,
        "started_at": record.started_at,
        "finished_at": record.finished_at,
        "duration": _duration_text(record.started_at, record.finished_at),
        "status": record.status,
        "status_label": _status_label(record.status),
        "status_class": _status_class(record.status),
        "exit_code": record.exit_code,
        "error_message": record.error_message,
        "html_available": html_available,
        "json_available": json_available,
        "summary_available": summary.available,
        "result_status": summary.result_status if summary.available else None,
        "target_mode": summary.target_mode if summary.available else None,
        "result_host": summary.result_host if summary.available else None,
        "result_root": summary.result_root if summary.available else None,
        "findings_total": summary.findings_total if summary.available else None,
        "all_findings_total": summary.all_findings_total if summary.available else None,
        "summary_findings_count": summary.summary_findings_count if summary.available else None,
        "instances_count": summary.instances_count if summary.available else None,
        "severity_counts": summary.severity_counts if summary.available else {},
        "kind_counts": summary.kind_counts if summary.available else {},
        "summary_error": summary.error,
        "should_poll": record.status in {"queued", "running"},
    }


def _status_class(status: str) -> str:
    normalized = status.strip().lower()
    if normalized in {"finished", "completed"}:
        return "status-completed"
    if normalized == "running":
        return "status-running"
    if normalized == "failed":
        return "status-failed"
    if normalized == "queued":
        return "status-pending"
    return "status-pending"


def _status_label(status: str) -> str:
    normalized = status.strip().lower()
    if normalized == "completed":
        return "Finished"
    return normalized.title() if normalized else "Unknown"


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


def _scan_form_context(
    request: Request,
    *,
    defaults: dict[str, str],
    error: str | None = None,
    selected_agent_health: AgentHealth | None = None,
) -> dict[str, Any]:
    agents = request.app.state.agent_registry.all()
    selected_agent_id = defaults.get("agent_id") or (agents[0].id if agents else "")
    return {
        "page_title": "Launch scan",
        "defaults": defaults,
        "agents": _agents_view(agents),
        "selected_agent_id": selected_agent_id,
        "selected_agent_health": _agent_health_view(selected_agent_health),
        "error": error,
    }


def _agents_view(agents: list[AgentConfig]) -> list[dict[str, str | None]]:
    return [
        {
            "id": agent.id,
            "name": agent.name,
            "base_url": agent.base_url,
            "description": agent.description,
        }
        for agent in agents
    ]


def _agent_health_view(health: AgentHealth | None) -> dict[str, Any] | None:
    if health is None:
        return None
    return {
        "available": health.available,
        "status": health.status,
        "status_label": "Connected" if health.available else "Unavailable",
        "status_class": "status-completed" if health.available else "status-failed",
        "base_url": health.agent.base_url,
        "error": health.error,
    }


__all__ = ["router"]
