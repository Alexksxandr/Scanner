from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from web.routes import admin, reports, scans, schedules
from web.services import AgentRegistry, FileScanResultStore, ResultLoader, ScannerAgentClient, ScannerAgentRunner
from web.services.agent_registry import DEFAULT_AGENTS_CONFIG_PATH
from web.services.schedule_runner import ScheduleRunner
from web.services.schedules import FileScheduleStore


def create_app(
    *,
    scan_base_dir: str | Path | None = None,
    store: FileScanResultStore | None = None,
    loader: ResultLoader | None = None,
    runner: object | None = None,
    agent_client: ScannerAgentClient | None = None,
    agent_base_url: str | None = None,
    agent_registry: AgentRegistry | None = None,
    agents_config_path: str | Path | None = None,
    scanner_config_path: str | Path | None = None,
    scanner_config_overrides_dir: str | Path | None = None,
    schedule_store: FileScheduleStore | None = None,
    schedule_runner: ScheduleRunner | None = None,
    enable_schedule_runner: bool | None = None,
) -> FastAPI:
    project_root = Path(__file__).resolve().parents[1]
    templates = Jinja2Templates(directory=str(project_root / "web" / "templates"))
    resolved_agents_config_path = _resolve_app_path(
        agents_config_path or os.environ.get("SCANNER_AGENTS_CONFIG_PATH"),
        default=DEFAULT_AGENTS_CONFIG_PATH,
        project_root=project_root,
    )
    resolved_scanner_config_path = _resolve_app_path(
        scanner_config_path or os.environ.get("SCANNER_CONFIG_PATH"),
        default=project_root / "config" / "scanner.yml",
        project_root=project_root,
    )
    resolved_scanner_config_overrides_dir = _resolve_app_path(
        scanner_config_overrides_dir or os.environ.get("SCANNER_CONFIG_OVERRIDES_DIR"),
        default=resolved_scanner_config_path.parent / "scanner.d",
        project_root=project_root,
    )

    resolved_store = store or FileScanResultStore(scan_base_dir or (project_root / "runtime" / "scans"))
    resolved_loader = loader or ResultLoader()
    registry_client_factory = (lambda _base_url, token=None: agent_client) if agent_client is not None else ScannerAgentClient
    resolved_agent_registry = agent_registry or AgentRegistry.from_config(
        config_path=resolved_agents_config_path,
        env_base_url=agent_base_url or os.environ.get("SCANNER_AGENT_BASE_URL"),
        client_factory=registry_client_factory,
    )
    default_agent = resolved_agent_registry.default_agent()
    resolved_agent_base_url = default_agent.base_url
    resolved_agent_client = agent_client or ScannerAgentClient(resolved_agent_base_url)
    resolved_runner = runner or ScannerAgentRunner(
        store=resolved_store,
        agent_client=agent_client,
        client_factory=ScannerAgentClient if agent_client is None else None,
        agent_registry=resolved_agent_registry,
        default_agent_base_url=resolved_agent_base_url,
        scanner_config_path=resolved_scanner_config_path,
        scanner_config_overrides_dir=resolved_scanner_config_overrides_dir,
        async_mode=True,
    )
    resolved_schedule_store = schedule_store or FileScheduleStore(resolved_store.base_dir.parent / "schedules")
    resolved_schedule_runner = schedule_runner or ScheduleRunner(
        schedule_store=resolved_schedule_store,
        scan_store=resolved_store,
        runner=resolved_runner,
        agent_registry=resolved_agent_registry,
        scanner_config_path=resolved_scanner_config_path,
    )
    should_start_schedule_runner = (
        _env_flag("SCANNER_ENABLE_SCHEDULE_RUNNER", default=True)
        if enable_schedule_runner is None
        else enable_schedule_runner
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if app.state.enable_schedule_runner:
            app.state.schedule_runner.start()
        try:
            yield
        finally:
            app.state.schedule_runner.stop()

    app = FastAPI(title="CMS Security Scanner", lifespan=lifespan)
    app.state.project_root = project_root
    app.state.templates = templates
    app.state.scanner_config_path = resolved_scanner_config_path
    app.state.scanner_config_overrides_dir = resolved_scanner_config_overrides_dir
    app.state.agents_config_path = resolved_agents_config_path
    app.state.store = resolved_store
    app.state.loader = resolved_loader
    app.state.agent_client = resolved_agent_client
    app.state.agent_client_override = agent_client is not None
    app.state.agent_client_factory = resolved_agent_registry.client_factory
    app.state.agent_registry = resolved_agent_registry
    app.state.agent_base_url = resolved_agent_base_url
    app.state.runner = resolved_runner
    app.state.schedule_store = resolved_schedule_store
    app.state.schedule_runner = resolved_schedule_runner
    app.state.enable_schedule_runner = should_start_schedule_runner

    app.mount("/static", StaticFiles(directory=str(project_root / "web" / "static")), name="static")
    app.include_router(scans.router)
    app.include_router(reports.router)
    app.include_router(admin.router)
    app.include_router(schedules.router)
    return app


def _resolve_app_path(value: str | Path | None, *, default: Path, project_root: Path) -> Path:
    path = Path(value) if value is not None else default
    if not path.is_absolute():
        path = project_root / path
    return path.resolve()


def _env_flag(name: str, *, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() not in {"0", "false", "no", "off", ""}


app = create_app()


__all__ = ["app", "create_app"]
