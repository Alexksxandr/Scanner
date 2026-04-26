from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Iterable

import httpx

from web.services.agent_registry import AgentConfig


@dataclass(frozen=True)
class AgentHealthCheckResult:
    agent: AgentConfig
    status: str
    http_status: int | None = None
    response_text: str | None = None
    response_time_ms: int | None = None
    error: str | None = None


def check_agent_health(agent: AgentConfig, *, timeout_seconds: float = 5.0) -> AgentHealthCheckResult:
    started = time.perf_counter()
    try:
        with httpx.Client(base_url=agent.base_url, timeout=timeout_seconds) as client:
            response = client.get("/health")
    except httpx.TimeoutException:
        return AgentHealthCheckResult(
            agent=agent,
            status="offline",
            response_time_ms=_elapsed_ms(started),
            error="timeout",
        )
    except httpx.HTTPError as exc:
        return AgentHealthCheckResult(
            agent=agent,
            status="offline",
            response_time_ms=_elapsed_ms(started),
            error=f"{type(exc).__name__}: {exc}",
        )
    except Exception as exc:
        return AgentHealthCheckResult(
            agent=agent,
            status="error",
            response_time_ms=_elapsed_ms(started),
            error=f"{type(exc).__name__}: {exc}",
        )

    response_text = _response_preview(response)
    if response.is_error:
        return AgentHealthCheckResult(
            agent=agent,
            status="error",
            http_status=response.status_code,
            response_text=response_text,
            response_time_ms=_elapsed_ms(started),
            error=f"HTTP {response.status_code}",
        )

    return AgentHealthCheckResult(
        agent=agent,
        status="online",
        http_status=response.status_code,
        response_text=response_text,
        response_time_ms=_elapsed_ms(started),
    )


def check_agents_health(
    agents: Iterable[AgentConfig],
    *,
    timeout_seconds: float = 5.0,
    max_workers: int = 8,
) -> list[AgentHealthCheckResult]:
    agent_list = list(agents)
    if not agent_list:
        return []

    worker_count = min(max_workers, len(agent_list))
    results: list[AgentHealthCheckResult | None] = [None] * len(agent_list)
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {
            executor.submit(check_agent_health, agent, timeout_seconds=timeout_seconds): index
            for index, agent in enumerate(agent_list)
        }
        for future in as_completed(futures):
            index = futures[future]
            agent = agent_list[index]
            try:
                results[index] = future.result()
            except Exception as exc:
                results[index] = AgentHealthCheckResult(
                    agent=agent,
                    status="error",
                    error=f"{type(exc).__name__}: {exc}",
                )

    return [result for result in results if result is not None]


def _elapsed_ms(started: float) -> int:
    return max(int(round((time.perf_counter() - started) * 1000)), 0)


def _response_preview(response: httpx.Response) -> str:
    text = response.text.strip()
    if not text:
        return ""
    if len(text) > 1000:
        return f"{text[:1000]}..."
    return text


__all__ = ["AgentHealthCheckResult", "check_agent_health", "check_agents_health"]
