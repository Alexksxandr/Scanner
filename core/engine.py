import logging
from typing import Any, Dict, List

from core.context import ScanContext
from core.models import Finding, Instance, Result
from discovery import cms_registry
from analyzers import registry as analyzer_registry

logger = logging.getLogger("core.engine")


def _runtime_metadata(ctx: ScanContext) -> Dict[str, Any]:
    metadata = getattr(ctx, "target_metadata", None) or {}
    runtime = metadata.get("runtime") if isinstance(metadata, dict) else None
    if isinstance(runtime, dict):
        return dict(runtime)

    target_mode = str(getattr(ctx, "target_mode", "local") or "local")
    runtime = {"type": target_mode}
    container_name = metadata.get("container_name") if isinstance(metadata, dict) else None
    if container_name:
        runtime["container_name"] = container_name
    return runtime


def _attach_instance_runtime(instance: Instance, ctx: ScanContext) -> None:
    metadata = getattr(instance, "metadata", None)
    if not isinstance(metadata, dict):
        metadata = {}
        instance.metadata = metadata
    metadata.setdefault("runtime", _runtime_metadata(ctx))


def _attach_finding_runtime(finding: Finding, ctx: ScanContext) -> None:
    metadata = getattr(finding, "metadata", None)
    if not isinstance(metadata, dict):
        metadata = {}
        finding.metadata = metadata
    metadata.setdefault("runtime", _runtime_metadata(ctx))


class Scanner:
    """Основная реализация сканера.

    Сканер:
    - берёт список CMS-модулей из `discovery.cms_registry`
    - для каждого модуля запускает `discover()` (поиск инстансов CMS)
    - затем для каждого найденного инстанса запускает `inventory()` (сбор компонентов/плагинов)
    - складывает результат в `Result.cms_data`
    """

    def run(self, ctx: ScanContext) -> Result:
        logger.info(f"Scanner started for host={ctx.host} root={ctx.root}")

        result = Result(
            status="ok",
            host=ctx.host,
            root=str(ctx.root),
            details={},
            target_mode=str(getattr(ctx, "target_mode", "local") or "local"),
            target_metadata=dict(getattr(ctx, "target_metadata", None) or {}),
        )

        try:
            # Получаем список доступных CMS-модулей и запускаем discover/inventory
            modules = cms_registry.get_cms_modules(ctx)
            total_plugins = 0
            cms_map: Dict[str, List[Instance]] = {}

            for mod in modules:
                module_key = mod.name

                try:
                    instances: List[Instance] = mod.discover(ctx)
                except Exception as e:
                    logger.info(f"Module {module_key} discover failed: {e}")
                    instances = []

                for inst in instances:
                    _attach_instance_runtime(inst, ctx)
                    try:
                        plugins = mod.inventory(inst)
                        # Сохраняем унифицированные Component-объекты в Instance
                        inst.components = plugins
                        p_count = len(plugins) if plugins else 0
                        total_plugins += p_count
                        logger.info(f"Found {p_count} component(s) in {inst.root_path} for {module_key}")
                    except Exception as e:
                        logger.info(f"Failed to inventory components for {getattr(inst, 'root_path', None)}: {e}")

                cms_map[module_key] = instances

            # Универсальная структура результата: `cms_data`
            result.cms_data = cms_map

            # Запускаем analyzers после inventory. Ошибка одного analyzer-а не валит весь скан.
            try:
                analyzers = analyzer_registry.get_analyzers(ctx)
            except Exception as e:
                logger.warning(f"Failed to load analyzers: {e}")
                analyzers = []

            analyzer_failures: Dict[str, Dict[str, Any]] = {}

            for analyzer in analyzers:
                analyzer_name = analyzer.__class__.__name__
                analyzer_id = f"{analyzer.__class__.__module__}.{analyzer.__class__.__name__}"
                if (
                    str(getattr(ctx, "target_mode", "local") or "local") == "container"
                    and analyzer.__class__.__module__ == "analyzers.engines.web_exposure"
                ):
                    logger.info(f"Skipping {analyzer_id} in container mode")
                    continue
                try:
                    new_findings = analyzer.run(ctx, result)
                    if new_findings:
                        for finding in new_findings:
                            _attach_finding_runtime(finding, ctx)
                        result.findings.extend(new_findings)
                except Exception as e:
                    logger.warning(f"Analyzer {analyzer_name} failed: {e}")

                    entry = analyzer_failures.get(analyzer_id)
                    if entry is None:
                        entry = {"count": 0, "examples": [], "last_error": None}
                        analyzer_failures[analyzer_id] = entry

                    entry["count"] = int(entry.get("count", 0)) + 1
                    error_msg = f"{type(e).__name__}: {e}"
                    entry["last_error"] = error_msg
                    examples = entry.get("examples")
                    if isinstance(examples, list) and len(examples) < 5:
                        if error_msg not in examples:
                            examples.append(error_msg)

            for analyzer_id, info in analyzer_failures.items():
                finding = Finding(
                    id="CORE-ANALYZER-FAILED",
                    kind="error",
                    message=f"Analyzer {analyzer_id} failed",
                    severity="medium",
                    instance_root=str(ctx.root),
                    metadata={
                        "analyzer": analyzer_id,
                        "count": info.get("count", 0),
                        "examples": info.get("examples", []),
                        "last_error": info.get("last_error"),
                    },
                )
                _attach_finding_runtime(finding, ctx)
                result.findings.append(finding)

            if cms_map:
                tot_instances = sum(len(v) for v in cms_map.values())
                logger.info(f"Discovery found {tot_instances} instances across {len(cms_map)} modules")
                logger.info(f"Total components discovered: {total_plugins}")
            else:
                logger.info("Discovery found no instances")
        except Exception as e:
            logger.error(f"CMS discovery failed: {e}")
            result.status = "error"
            result.details = {"error": str(e)}

        return result
