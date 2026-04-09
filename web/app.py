from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from web.routes import reports, scans
from web.services import FileScanResultStore, ResultLoader, SubprocessScanRunner


def create_app(
    *,
    scan_base_dir: str | Path | None = None,
    store: FileScanResultStore | None = None,
    loader: ResultLoader | None = None,
    runner: SubprocessScanRunner | None = None,
) -> FastAPI:
    project_root = Path(__file__).resolve().parents[1]
    templates = Jinja2Templates(directory=str(project_root / "web" / "templates"))

    resolved_store = store or FileScanResultStore(scan_base_dir or (project_root / "runtime" / "scans"))
    resolved_loader = loader or ResultLoader()
    resolved_runner = runner or SubprocessScanRunner(
        store=resolved_store,
        project_root=project_root,
        async_mode=True,
    )

    app = FastAPI(title="CMS Security Scanner")
    app.state.project_root = project_root
    app.state.templates = templates
    app.state.store = resolved_store
    app.state.loader = resolved_loader
    app.state.runner = resolved_runner
    app.mount("/static", StaticFiles(directory=str(project_root / "web" / "static")), name="static")
    app.include_router(scans.router)
    app.include_router(reports.router)
    return app


app = create_app()


__all__ = ["app", "create_app"]
