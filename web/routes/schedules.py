from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from web.services.agent_registry import AgentConfig
from web.services.schedules import (
    group_schedules_by_slot_and_server,
    list_schedule_slots,
    validate_time_slot,
)

router = APIRouter()


@router.get("/schedules", name="schedules")
async def schedules_page(request: Request):
    selected_slot = _selected_slot(request.query_params.get("slot"))
    schedules = request.app.state.schedule_store.list_scheduled_scans()
    grouped = group_schedules_by_slot_and_server(schedules)
    agents = request.app.state.agent_registry.all()
    message = _message_from_query(request)
    return request.app.state.templates.TemplateResponse(
        request,
        "schedules.html",
        {
            "page_title": "Scan schedules",
            "slots": _slot_views(grouped),
            "selected_slot": selected_slot,
            "agents": [_agent_view(agent) for agent in agents],
            "slot_form": _slot_form_view(selected_slot, grouped, agents) if selected_slot else None,
            "message": message,
        },
    )


@router.get("/schedules/{time_slot}", name="schedule_slot")
async def schedule_slot(request: Request, time_slot: str):
    try:
        slot = validate_time_slot(time_slot)
    except ValueError:
        slot = list_schedule_slots()[0]
    return RedirectResponse(url=f"{request.url_for('schedules')}?slot={slot}", status_code=303)


@router.post("/schedules/{time_slot}", name="save_schedule_slot")
async def save_schedule_slot(request: Request, time_slot: str):
    try:
        slot = validate_time_slot(time_slot)
    except ValueError:
        return RedirectResponse(url=str(request.url_for("schedules")), status_code=303)

    form = await _parse_form(request)
    agents = request.app.state.agent_registry.all()
    items: list[dict[str, str]] = []
    for agent in agents:
        containers = _parse_containers(form.get(f"containers__{agent.id}", ""))
        for container in containers:
            items.append(
                {
                    "server_id": agent.id,
                    "agent_id": agent.id,
                    "cms_container_id": container,
                }
            )

    request.app.state.schedule_store.save_schedule_for_slot(slot, items)
    return RedirectResponse(url=f"{request.url_for('schedules')}?slot={slot}&saved=1", status_code=303)


@router.post("/schedules/{time_slot}/delete", name="delete_schedule_slot")
async def delete_schedule_slot(request: Request, time_slot: str):
    try:
        slot = validate_time_slot(time_slot)
    except ValueError:
        return RedirectResponse(url=str(request.url_for("schedules")), status_code=303)

    request.app.state.schedule_store.clear_schedule_slot(slot)
    return RedirectResponse(url=f"{request.url_for('schedules')}?slot={slot}&deleted=1", status_code=303)


async def _parse_form(request: Request) -> dict[str, str]:
    body = (await request.body()).decode("utf-8", errors="replace")
    parsed = parse_qs(body, keep_blank_values=True)
    return {key: values[-1] if values else "" for key, values in parsed.items()}


def _selected_slot(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    try:
        return validate_time_slot(value)
    except ValueError:
        return None


def _slot_views(grouped: dict[str, dict[str, list[Any]]]) -> list[dict[str, Any]]:
    views: list[dict[str, Any]] = []
    for slot in list_schedule_slots():
        groups = []
        for server_id in sorted(grouped.get(slot, {})):
            items = grouped[slot][server_id]
            groups.append(
                {
                    "server_id": server_id,
                    "containers": [item.cms_container_id for item in items],
                }
            )
        views.append({"time_slot": slot, "groups": groups, "is_empty": not groups})
    return views


def _slot_form_view(
    time_slot: str,
    grouped: dict[str, dict[str, list[Any]]],
    agents: list[AgentConfig],
) -> dict[str, Any]:
    slot_groups = grouped.get(time_slot, {})
    values = {
        agent.id: "\n".join(item.cms_container_id for item in slot_groups.get(agent.id, []))
        for agent in agents
    }
    return {"time_slot": time_slot, "values": values}


def _agent_view(agent: AgentConfig) -> dict[str, str | None]:
    return {
        "id": agent.id,
        "name": agent.name,
        "base_url": agent.base_url,
        "description": agent.description,
    }


def _parse_containers(raw_value: str) -> list[str]:
    containers: list[str] = []
    seen: set[str] = set()
    for chunk in raw_value.replace(",", "\n").splitlines():
        container = chunk.strip()
        if not container or container in seen:
            continue
        seen.add(container)
        containers.append(container)
    return containers


def _message_from_query(request: Request) -> str | None:
    if request.query_params.get("saved"):
        return "Schedule saved."
    if request.query_params.get("deleted"):
        return "Slot cleared."
    return None


__all__ = ["router"]
