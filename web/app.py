from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from web.routes import reports, scans
from web.services import AgentRegistry, FileScanResultStore, ResultLoader, ScannerAgentClient, ScannerAgentRunner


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
) -> FastAPI:
    project_root = Path(__file__).resolve().parents[1]
    templates = Jinja2Templates(directory=str(project_root / "web" / "templates"))

    resolved_store = store or FileScanResultStore(scan_base_dir or (project_root / "runtime" / "scans"))
    resolved_loader = loader or ResultLoader()
    registry_client_factory = (lambda _base_url, token=None: agent_client) if agent_client is not None else ScannerAgentClient
    resolved_agent_registry = agent_registry or AgentRegistry.from_config(
        config_path=agents_config_path,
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
        async_mode=True,
    )

    app = FastAPI(title="CMS Security Scanner")
    app.state.project_root = project_root
    app.state.templates = templates
    app.state.store = resolved_store
    app.state.loader = resolved_loader
    app.state.agent_client = resolved_agent_client
    app.state.agent_client_factory = resolved_agent_registry.client_factory
    app.state.agent_registry = resolved_agent_registry
    app.state.agent_base_url = resolved_agent_base_url
    app.state.runner = resolved_runner
    app.mount("/static", StaticFiles(directory=str(project_root / "web" / "static")), name="static")
    app.include_router(scans.router)
    app.include_router(reports.router)
    return app


app = create_app()


__all__ = ["app", "create_app"]
