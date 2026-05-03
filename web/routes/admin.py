from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse

from web.models import AuditRequest
from web.services.agent_busy import get_agent_current_request
from web.services.agent_health import AgentHealthCheckResult, check_agents_health
from web.services.agent_registry import AgentConfig, AgentRegistry, load_agents_from_text
from web.services.scan_queue import get_agent_queued_count
from web.services.config_editor import (
    ConfigValidationResult,
    backup_config,
    read_text_config,
    validate_agents_config,
    validate_scanner_config,
    write_text_config,
)
from web.services.scanner_agent_client import ScannerAgentClient
from web.services.scanner_config_store import (
    ScannerConfigSelection,
    resolve_scanner_config_selection,
    scanner_config_options,
)

router = APIRouter()


@router.get("/agents", name="agents_status")
async def agents_status(request: Request):
    return request.app.state.templates.TemplateResponse(
        request,
        "agents_status.html",
        _agents_status_context(request),
    )


@router.post("/agents/check", name="check_agents_status")
async def check_agents_status(request: Request):
    agents = request.app.state.agent_registry.all()
    health_results = check_agents_health(agents, timeout_seconds=5.0)
    return request.app.state.templates.TemplateResponse(
        request,
        "agents_status.html",
        _agents_status_context(
            request,
            health_results=health_results,
            message="Agents health check completed.",
        ),
    )


@router.get("/config/scanner", name="scanner_config_editor")
async def scanner_config_editor(request: Request):
    selection = _scanner_config_selection(request, request.query_params.get("config_id"))
    try:
        text = read_text_config(selection.read_path)
        errors: list[str] = []
        status_code = 200
    except Exception as exc:
        text = ""
        errors = [f"Failed to read config: {exc}"]
        status_code = 500

    return request.app.state.templates.TemplateResponse(
        request,
        "config_scanner.html",
            _config_context(
                request,
                page_title="Scanner config",
                config_path=selection.target_path,
                config_text=text,
                errors=errors,
                selected_config=selection,
            ),
        status_code=status_code,
    )


@router.post("/config/scanner", name="save_scanner_config")
async def save_scanner_config(request: Request):
    form = await _parse_form(request)
    text = form.get("config_text", "")
    action = form.get("action", "save")
    selection = _scanner_config_selection(request, form.get("config_id"))
    path = selection.target_path

    if action == "copy_global":
        try:
            text = read_text_config(_scanner_config_path(request))
            errors: list[str] = []
            status_code = 200
        except Exception as exc:
            errors = [f"Failed to read global config: {exc}"]
            status_code = 500
        return request.app.state.templates.TemplateResponse(
            request,
            "config_scanner.html",
            _config_context(
                request,
                page_title="Scanner config",
                config_path=path,
                config_text=text,
                errors=errors,
                selected_config=selection,
            ),
            status_code=status_code,
        )

    if action == "delete_override":
        if selection.is_global or not selection.target_path.exists():
            errors = ["Selected config does not have a server-specific override."]
            status_code = 400
            backup_path = None
        else:
            try:
                backup_path = backup_config(selection.target_path)
                selection.target_path.unlink()
                errors = []
                status_code = 200
            except Exception as exc:
                errors = [f"Failed to delete override: {exc}"]
                backup_path = None
                status_code = 500
        refreshed = _scanner_config_selection(request, selection.id)
        try:
            text = read_text_config(refreshed.read_path)
        except Exception:
            pass
        return request.app.state.templates.TemplateResponse(
            request,
            "config_scanner.html",
            _config_context(
                request,
                page_title="Scanner config",
                config_path=refreshed.target_path,
                config_text=text,
                errors=errors,
                message="Server-specific override removed. This agent now uses global scanner config." if not errors else None,
                backup_path=backup_path,
                selected_config=refreshed,
            ),
            status_code=status_code,
        )

    validation = validate_scanner_config(text)
    if action == "validate":
        return request.app.state.templates.TemplateResponse(
            request,
            "config_scanner.html",
            _config_context(
                request,
                page_title="Scanner config",
                config_path=path,
                config_text=text,
                validation=validation,
                message="YAML is valid." if validation.valid else None,
                selected_config=selection,
            ),
            status_code=200 if validation.valid else 400,
        )

    if not validation.valid:
        return request.app.state.templates.TemplateResponse(
            request,
            "config_scanner.html",
            _config_context(
                request,
                page_title="Scanner config",
                config_path=path,
                config_text=text,
                validation=validation,
                selected_config=selection,
            ),
            status_code=400,
        )

    try:
        backup_path = backup_config(path) if path.exists() else None
        write_text_config(path, text)
    except Exception as exc:
        return request.app.state.templates.TemplateResponse(
            request,
            "config_scanner.html",
            _config_context(
                request,
                page_title="Scanner config",
                config_path=path,
                config_text=text,
                validation=validation,
                errors=[f"Failed to save config: {exc}"],
                selected_config=selection,
            ),
            status_code=500,
        )

    refreshed = _scanner_config_selection(request, selection.id)
    return request.app.state.templates.TemplateResponse(
        request,
        "config_scanner.html",
        _config_context(
            request,
            page_title="Scanner config",
            config_path=path,
            config_text=text,
            validation=validation,
            message="Config saved successfully. Changes will affect new scans.",
            backup_path=backup_path,
            selected_config=refreshed,
        ),
    )


@router.get("/config/scanner/download", name="download_scanner_config")
async def download_scanner_config(request: Request):
    selection = _scanner_config_selection(request, request.query_params.get("config_id"))
    path = selection.read_path
    if not path.exists() or not path.is_file():
        raise HTTPException(status_code=404, detail="Scanner config is not available.")
    return FileResponse(path, media_type="application/x-yaml", filename=path.name)


@router.get("/config/agents", name="agents_config_editor")
async def agents_config_editor(request: Request):
    path = _agents_config_path(request)
    try:
        text = read_text_config(path)
        validation = validate_agents_config(text, source=str(path))
        errors: list[str] = []
        status_code = 200
    except Exception as exc:
        text = ""
        validation = None
        errors = [f"Failed to read config: {exc}"]
        status_code = 500

    return request.app.state.templates.TemplateResponse(
        request,
        "config_agents.html",
        _config_context(
            request,
            page_title="Agents config",
            config_path=path,
            config_text=text,
            validation=validation,
            errors=errors,
        ),
        status_code=status_code,
    )


@router.post("/config/agents", name="save_agents_config")
async def save_agents_config(request: Request):
    form = await _parse_form(request)
    text = form.get("config_text", "")
    action = form.get("action", "save")
    path = _agents_config_path(request)
    validation = validate_agents_config(text, source=str(path))
    if action == "validate":
        return request.app.state.templates.TemplateResponse(
            request,
            "config_agents.html",
            _config_context(
                request,
                page_title="Agents config",
                config_path=path,
                config_text=text,
                validation=validation,
                message="YAML is valid." if validation.valid else None,
            ),
            status_code=200 if validation.valid else 400,
        )

    if not validation.valid:
        return request.app.state.templates.TemplateResponse(
            request,
            "config_agents.html",
            _config_context(
                request,
                page_title="Agents config",
                config_path=path,
                config_text=text,
                validation=validation,
            ),
            status_code=400,
        )

    try:
        registry = _build_agent_registry(request, path=path, text=text)
        backup_path = backup_config(path)
        write_text_config(path, text)
        _apply_agent_registry(request, registry)
    except Exception as exc:
        return request.app.state.templates.TemplateResponse(
            request,
            "config_agents.html",
            _config_context(
                request,
                page_title="Agents config",
                config_path=path,
                config_text=text,
                validation=validation,
                errors=[f"Failed to save config: {exc}"],
            ),
            status_code=500,
        )

    return request.app.state.templates.TemplateResponse(
        request,
        "config_agents.html",
        _config_context(
            request,
            page_title="Agents config",
            config_path=path,
            config_text=text,
            validation=validation,
            message="Config saved successfully. Changes will affect new scans.",
            backup_path=backup_path,
        ),
    )


@router.get("/config/agents/download", name="download_agents_config")
async def download_agents_config(request: Request):
    path = _agents_config_path(request)
    if not path.exists() or not path.is_file():
        raise HTTPException(status_code=404, detail="Agents config is not available.")
    return FileResponse(path, media_type="application/x-yaml", filename=path.name)


async def _parse_form(request: Request) -> dict[str, str]:
    body = (await request.body()).decode("utf-8", errors="replace")
    parsed = parse_qs(body, keep_blank_values=True)
    return {key: values[-1] if values else "" for key, values in parsed.items()}


def _agents_status_context(
    request: Request,
    *,
    health_results: list[AgentHealthCheckResult] | None = None,
    message: str | None = None,
) -> dict[str, Any]:
    result_by_id = {result.agent.id: result for result in health_results or []}
    agents = [
        _agent_status_view(
            agent,
            health_result=result_by_id.get(agent.id),
            current_request=get_agent_current_request(request.app.state.store, agent.id),
            queued_count=get_agent_queued_count(request.app.state.store, agent.id),
        )
        for agent in request.app.state.agent_registry.all()
    ]
    return {
        "page_title": "Agents status",
        "agents": agents,
        "message": message,
    }


def _agent_status_view(
    agent: AgentConfig,
    *,
    health_result: AgentHealthCheckResult | None,
    current_request: AuditRequest | None,
    queued_count: int,
) -> dict[str, Any]:
    token_sources = _token_sources(agent)
    warnings: list[str] = []
    if len(token_sources) > 1:
        warnings.append("Multiple token sources configured; priority is token_env > token_file > token.")
    if agent.token:
        warnings.append("Inline token is for dev/test only.")

    if health_result is None:
        health = {
            "status": "not checked",
            "status_class": "status-pending",
            "http_status": None,
            "response_text": None,
            "response_time_ms": None,
            "error": None,
        }
    else:
        health = {
            "status": health_result.status,
            "status_class": _health_status_class(health_result.status),
            "http_status": health_result.http_status,
            "response_text": health_result.response_text,
            "response_time_ms": health_result.response_time_ms,
            "error": health_result.error,
        }

    return {
        "id": agent.id,
        "name": agent.name,
        "base_url": agent.base_url,
        "description": agent.description,
        "token_source": _token_source_label(token_sources),
        "warnings": warnings,
        "busy": current_request is not None,
        "current_request": current_request,
        "queued_count": queued_count,
        "health": health,
    }


def _config_context(
    request: Request,
    *,
    page_title: str,
    config_path: Path,
    config_text: str,
    validation: ConfigValidationResult | None = None,
    errors: list[str] | None = None,
    message: str | None = None,
    backup_path: Path | None = None,
    selected_config: ScannerConfigSelection | None = None,
) -> dict[str, Any]:
    merged_errors = list(errors or [])
    warnings: list[str] = []
    if validation is not None:
        merged_errors.extend(validation.errors)
        warnings.extend(validation.warnings)
    return {
        "page_title": page_title,
        "config_path": config_path,
        "config_text": config_text,
        "scanner_config_options": scanner_config_options(request.app.state.agent_registry.all()),
        "selected_config": selected_config,
        "message": message,
        "backup_path": backup_path,
        "errors": merged_errors,
        "warnings": warnings,
    }


def _build_agent_registry(request: Request, *, path: Path, text: str) -> AgentRegistry:
    client_factory = request.app.state.agent_registry.client_factory
    return AgentRegistry(
        load_agents_from_text(text, source=str(path)),
        client_factory=client_factory,
    )


def _apply_agent_registry(request: Request, registry: AgentRegistry) -> None:
    request.app.state.agent_registry = registry
    request.app.state.agent_client_factory = registry.client_factory
    default_agent = registry.default_agent()
    request.app.state.agent_base_url = default_agent.base_url

    if not getattr(request.app.state, "agent_client_override", False):
        request.app.state.agent_client = ScannerAgentClient(default_agent.base_url)

    runner = getattr(request.app.state, "runner", None)
    if hasattr(runner, "agent_registry"):
        runner.agent_registry = registry
    if hasattr(runner, "default_agent_base_url"):
        runner.default_agent_base_url = default_agent.base_url

    schedule_runner = getattr(request.app.state, "schedule_runner", None)
    if hasattr(schedule_runner, "agent_registry"):
        schedule_runner.agent_registry = registry


def _scanner_config_path(request: Request) -> Path:
    return Path(request.app.state.scanner_config_path)


def _scanner_config_overrides_dir(request: Request) -> Path:
    return Path(request.app.state.scanner_config_overrides_dir)


def _scanner_config_selection(request: Request, selection_id: str | None) -> ScannerConfigSelection:
    return resolve_scanner_config_selection(
        selection_id=selection_id,
        agents=request.app.state.agent_registry.all(),
        global_path=_scanner_config_path(request),
        overrides_dir=_scanner_config_overrides_dir(request),
    )


def _agents_config_path(request: Request) -> Path:
    return Path(request.app.state.agents_config_path)


def _token_sources(agent: AgentConfig) -> list[tuple[str, str | None]]:
    sources: list[tuple[str, str | None]] = []
    if agent.token_env:
        sources.append(("token_env", agent.token_env))
    if agent.token_file:
        sources.append(("token_file", agent.token_file))
    if agent.token:
        sources.append(("inline token", None))
    return sources


def _token_source_label(token_sources: list[tuple[str, str | None]]) -> str:
    if not token_sources:
        return "no token"
    return "; ".join(
        source_name if source_value is None else f"{source_name}: {source_value}"
        for source_name, source_value in token_sources
    )


def _health_status_class(status: str) -> str:
    if status == "online":
        return "status-completed"
    if status in {"offline", "error"}:
        return "status-failed"
    return "status-pending"


__all__ = ["router"]
