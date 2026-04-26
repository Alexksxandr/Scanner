from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from web.services.agent_registry import AgentConfig


GLOBAL_SCANNER_CONFIG_ID = "__global__"


@dataclass(frozen=True)
class ScannerConfigOption:
    id: str
    label: str
    description: str


@dataclass(frozen=True)
class ScannerConfigSelection:
    id: str
    label: str
    target_path: Path
    read_path: Path
    is_global: bool
    is_override: bool
    inherited_from_global: bool


def scanner_config_options(agents: list[AgentConfig]) -> list[ScannerConfigOption]:
    options = [
        ScannerConfigOption(
            id=GLOBAL_SCANNER_CONFIG_ID,
            label="Global default",
            description="Fallback config for agents without a server-specific override.",
        )
    ]
    options.extend(
        ScannerConfigOption(
            id=agent.id,
            label=agent.name,
            description=agent.base_url,
        )
        for agent in agents
    )
    return options


def resolve_scanner_config_selection(
    *,
    selection_id: str | None,
    agents: list[AgentConfig],
    global_path: Path,
    overrides_dir: Path,
) -> ScannerConfigSelection:
    normalized = _normalize_selection_id(selection_id)
    if normalized == GLOBAL_SCANNER_CONFIG_ID:
        return ScannerConfigSelection(
            id=GLOBAL_SCANNER_CONFIG_ID,
            label="Global default",
            target_path=global_path,
            read_path=global_path,
            is_global=True,
            is_override=False,
            inherited_from_global=False,
        )

    by_id = {agent.id: agent for agent in agents}
    if normalized not in by_id:
        normalized = GLOBAL_SCANNER_CONFIG_ID
        return resolve_scanner_config_selection(
            selection_id=normalized,
            agents=agents,
            global_path=global_path,
            overrides_dir=overrides_dir,
        )

    agent = by_id[normalized]
    target_path = scanner_config_override_path(overrides_dir, agent.id)
    override_exists = target_path.exists()
    return ScannerConfigSelection(
        id=agent.id,
        label=agent.name,
        target_path=target_path,
        read_path=target_path if override_exists else global_path,
        is_global=False,
        is_override=override_exists,
        inherited_from_global=not override_exists,
    )


def scanner_config_override_path(overrides_dir: Path, agent_id: str) -> Path:
    return overrides_dir / f"{quote(agent_id, safe='')}.yml"


def find_scanner_config_for_agent(
    *,
    agent_id: str | None,
    global_path: Path,
    overrides_dir: Path,
) -> Path:
    normalized = str(agent_id or "").strip()
    if normalized:
        override_path = scanner_config_override_path(overrides_dir, normalized)
        if override_path.exists() and override_path.is_file():
            return override_path
    return global_path


def _normalize_selection_id(value: str | None) -> str:
    normalized = str(value or "").strip()
    return normalized or GLOBAL_SCANNER_CONFIG_ID


__all__ = [
    "GLOBAL_SCANNER_CONFIG_ID",
    "ScannerConfigOption",
    "ScannerConfigSelection",
    "find_scanner_config_for_agent",
    "resolve_scanner_config_selection",
    "scanner_config_options",
    "scanner_config_override_path",
]
