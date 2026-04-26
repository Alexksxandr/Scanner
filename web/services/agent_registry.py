from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlparse

from web.services.scanner_agent_client import ScannerAgentClient, ScannerAgentClientError


DEFAULT_AGENT_BASE_URL = "http://localhost:8001"
DEFAULT_AGENTS_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "agents.yml"


class AgentRegistryError(RuntimeError):
    pass


@dataclass(frozen=True)
class AgentConfig:
    id: str
    name: str
    base_url: str
    description: str | None = None


@dataclass(frozen=True)
class AgentHealth:
    agent: AgentConfig
    available: bool
    status: str
    error: str | None = None


ClientFactory = Callable[[str], ScannerAgentClient]


class AgentRegistry:
    def __init__(
        self,
        agents: Iterable[AgentConfig],
        *,
        client_factory: ClientFactory = ScannerAgentClient,
    ) -> None:
        self._agents = _validate_agents(list(agents))
        self._by_id = {agent.id: agent for agent in self._agents}
        self.client_factory = client_factory

    @classmethod
    def from_config(
        cls,
        *,
        config_path: str | Path | None = None,
        env_base_url: str | None = None,
        client_factory: ClientFactory = ScannerAgentClient,
    ) -> "AgentRegistry":
        return cls(
            load_agents(config_path=config_path, env_base_url=env_base_url),
            client_factory=client_factory,
        )

    def all(self) -> list[AgentConfig]:
        return list(self._agents)

    def default_agent(self) -> AgentConfig:
        return self._agents[0]

    def get_agent(self, agent_id: str) -> AgentConfig:
        normalized = str(agent_id or "").strip()
        if not normalized:
            raise AgentRegistryError("Agent id is required.")
        try:
            return self._by_id[normalized]
        except KeyError as exc:
            raise AgentRegistryError(f"Unknown scanner agent: {normalized}") from exc

    def health(self, agent_id: str) -> AgentHealth:
        agent = self.get_agent(agent_id)
        try:
            payload = self.client_factory(agent.base_url).health()
        except ScannerAgentClientError as exc:
            return AgentHealth(agent=agent, available=False, status="unavailable", error=str(exc))
        except Exception as exc:
            return AgentHealth(agent=agent, available=False, status="unavailable", error=f"{type(exc).__name__}: {exc}")

        status = str(payload.get("status") or "unknown").strip().lower()
        return AgentHealth(agent=agent, available=status == "ok", status=status or "unknown")


def load_agents(
    *,
    config_path: str | Path | None = None,
    env_base_url: str | None = None,
) -> list[AgentConfig]:
    path = Path(config_path) if config_path is not None else DEFAULT_AGENTS_CONFIG_PATH
    if path.exists():
        payload = _load_config_payload(path)
        raw_agents = payload.get("agents") if isinstance(payload, dict) else None
        if raw_agents is None:
            raise AgentRegistryError(f"Agents config {path} must contain an 'agents' list.")
        if not isinstance(raw_agents, list):
            raise AgentRegistryError(f"Agents config {path} has invalid 'agents' value.")
        return _validate_agents([_agent_from_payload(item, source=str(path)) for item in raw_agents])

    base_url = (env_base_url if env_base_url is not None else os.environ.get("SCANNER_AGENT_BASE_URL")) or DEFAULT_AGENT_BASE_URL
    return _validate_agents([
        AgentConfig(
            id="default",
            name="Default scanner-agent",
            base_url=_normalize_base_url(base_url, source="SCANNER_AGENT_BASE_URL"),
            description="Fallback agent from SCANNER_AGENT_BASE_URL.",
        )
    ])


def get_agent(
    agent_id: str,
    *,
    agents: Iterable[AgentConfig] | None = None,
    config_path: str | Path | None = None,
) -> AgentConfig:
    registry = AgentRegistry(agents if agents is not None else load_agents(config_path=config_path))
    return registry.get_agent(agent_id)


def health(
    agent_id: str,
    *,
    agents: Iterable[AgentConfig] | None = None,
    config_path: str | Path | None = None,
    client_factory: ClientFactory = ScannerAgentClient,
) -> AgentHealth:
    registry = AgentRegistry(
        agents if agents is not None else load_agents(config_path=config_path),
        client_factory=client_factory,
    )
    return registry.health(agent_id)


def _validate_agents(agents: list[AgentConfig]) -> list[AgentConfig]:
    if not agents:
        raise AgentRegistryError("At least one scanner agent must be configured.")

    seen: set[str] = set()
    validated: list[AgentConfig] = []
    for agent in agents:
        agent_id = agent.id.strip()
        if not agent_id:
            raise AgentRegistryError("Agent id must not be empty.")
        if agent_id in seen:
            raise AgentRegistryError(f"Duplicate scanner agent id: {agent_id}")
        seen.add(agent_id)
        validated.append(
            AgentConfig(
                id=agent_id,
                name=agent.name.strip() or agent_id,
                base_url=_normalize_base_url(agent.base_url, source=f"agent {agent_id}"),
                description=_optional_text(agent.description),
            )
        )
    return validated


def _agent_from_payload(payload: Any, *, source: str) -> AgentConfig:
    if not isinstance(payload, dict):
        raise AgentRegistryError(f"Agent entry in {source} must be an object.")
    agent_id = str(payload.get("id") or "").strip()
    name = str(payload.get("name") or agent_id).strip()
    base_url = str(payload.get("base_url") or "").strip()
    description = _optional_text(payload.get("description"))
    return AgentConfig(id=agent_id, name=name, base_url=base_url, description=description)


def _normalize_base_url(value: str, *, source: str) -> str:
    normalized = str(value or "").strip().rstrip("/")
    parsed = urlparse(normalized)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise AgentRegistryError(f"{source} base_url must be a valid HTTP URL.")
    return normalized


def _load_config_payload(path: Path) -> dict[str, Any]:
    if path.suffix.lower() == ".json":
        return _load_json_payload(path)

    try:
        import yaml  # type: ignore
    except Exception:
        return _load_agents_yaml_fallback(path)

    try:
        payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception as exc:
        raise AgentRegistryError(f"Failed to read agents config {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise AgentRegistryError(f"Agents config {path} must be an object.")
    return payload


def _load_json_payload(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise AgentRegistryError(f"Failed to read agents config {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise AgentRegistryError(f"Agents config {path} must be an object.")
    return payload


def _load_agents_yaml_fallback(path: Path) -> dict[str, Any]:
    agents: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    agents_indent: int | None = None

    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()

        if agents_indent is None:
            if stripped == "agents:":
                agents_indent = indent
            continue

        if indent <= agents_indent and not stripped.startswith("- "):
            break

        if stripped.startswith("- "):
            if current is not None:
                agents.append(current)
            current = {}
            inline = stripped[2:].strip()
            if inline:
                key, value = _split_yaml_pair(inline)
                current[key] = _strip_yaml_scalar(value)
            continue

        if current is not None and ":" in stripped:
            key, value = _split_yaml_pair(stripped)
            current[key] = _strip_yaml_scalar(value)

    if current is not None:
        agents.append(current)
    return {"agents": agents}


def _split_yaml_pair(value: str) -> tuple[str, str]:
    if ":" not in value:
        raise AgentRegistryError("Invalid agents YAML entry.")
    key, raw_value = value.split(":", 1)
    return key.strip(), raw_value.strip()


def _strip_yaml_scalar(value: str) -> str:
    return value.strip().strip("'\"")


def _optional_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


__all__ = [
    "AgentConfig",
    "AgentHealth",
    "AgentRegistry",
    "AgentRegistryError",
    "DEFAULT_AGENTS_CONFIG_PATH",
    "load_agents",
    "get_agent",
    "health",
]
