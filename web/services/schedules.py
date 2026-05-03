from __future__ import annotations

import json
import threading
from dataclasses import asdict, dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from web.services.agent_registry import AgentRegistryError
from web.services.scan_queue import dispatch_next_request_for_agent


DEFAULT_SCAN_ROOT = "/bitnami/moodle"
SCHEDULE_SLOTS = tuple(f"{hour:02d}:{minute:02d}" for hour in range(24) for minute in (0, 30))


@dataclass(frozen=True)
class ScheduledScan:
    id: str
    time_slot: str
    cms_container_id: str
    server_id: str
    agent_id: str
    enabled: bool
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class ScheduleRunLog:
    id: str
    scheduled_scan_id: str
    run_date: str
    time_slot: str
    created_request_id: str
    created_at: str


class FileScheduleStore:
    def __init__(self, base_dir: str | Path) -> None:
        self.base_dir = Path(base_dir).expanduser()
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.schedules_path = self.base_dir / "scheduled_scans.json"
        self.run_log_path = self.base_dir / "schedule_run_log.json"
        self._lock = threading.RLock()

    def list_scheduled_scans(self) -> list[ScheduledScan]:
        with self._lock:
            return sorted(
                self._read_schedules_unlocked(),
                key=lambda item: (item.time_slot, item.server_id, item.cms_container_id, item.id),
            )

    def get_schedule_for_slot(self, time_slot: str) -> list[ScheduledScan]:
        normalized_slot = validate_time_slot(time_slot)
        return [item for item in self.list_scheduled_scans() if item.time_slot == normalized_slot]

    def save_schedule_for_slot(self, time_slot: str, items: list[dict[str, str]]) -> list[ScheduledScan]:
        normalized_slot = validate_time_slot(time_slot)
        now = _utc_now()
        normalized_items = _normalize_slot_items(items)
        with self._lock:
            schedules = self._read_schedules_unlocked()
            existing_for_slot = {
                (item.server_id, item.agent_id, item.cms_container_id): item
                for item in schedules
                if item.time_slot == normalized_slot
            }
            kept = [item for item in schedules if item.time_slot != normalized_slot]
            saved: list[ScheduledScan] = []
            for item in normalized_items:
                key = (item["server_id"], item["agent_id"], item["cms_container_id"])
                existing = existing_for_slot.get(key)
                scheduled = ScheduledScan(
                    id=existing.id if existing else str(uuid4()),
                    time_slot=normalized_slot,
                    cms_container_id=item["cms_container_id"],
                    server_id=item["server_id"],
                    agent_id=item["agent_id"],
                    enabled=True,
                    created_at=existing.created_at if existing else now,
                    updated_at=now,
                )
                saved.append(scheduled)
            self._write_schedules_unlocked(kept + saved)
            return sorted(saved, key=lambda item: (item.server_id, item.cms_container_id, item.id))

    def clear_schedule_slot(self, time_slot: str) -> None:
        normalized_slot = validate_time_slot(time_slot)
        with self._lock:
            schedules = [item for item in self._read_schedules_unlocked() if item.time_slot != normalized_slot]
            self._write_schedules_unlocked(schedules)

    def delete_schedule_item(self, schedule_id: str) -> bool:
        normalized_id = str(schedule_id or "").strip()
        if not normalized_id:
            return False
        with self._lock:
            schedules = self._read_schedules_unlocked()
            kept = [item for item in schedules if item.id != normalized_id]
            if len(kept) == len(schedules):
                return False
            self._write_schedules_unlocked(kept)
            return True

    def get_due_scheduled_scans(self, current_datetime: datetime) -> list[ScheduledScan]:
        time_slot = time_slot_for_datetime(current_datetime)
        return [item for item in self.get_schedule_for_slot(time_slot) if item.enabled]

    def has_run_log(self, scheduled_scan_id: str, run_date: str, time_slot: str) -> bool:
        normalized_slot = validate_time_slot(time_slot)
        with self._lock:
            return any(
                item.scheduled_scan_id == scheduled_scan_id
                and item.run_date == run_date
                and item.time_slot == normalized_slot
                for item in self._read_run_logs_unlocked()
            )

    def add_run_log(
        self,
        *,
        scheduled_scan_id: str,
        run_date: str,
        time_slot: str,
        created_request_id: str,
        created_at: str | None = None,
    ) -> ScheduleRunLog:
        normalized_slot = validate_time_slot(time_slot)
        log = ScheduleRunLog(
            id=str(uuid4()),
            scheduled_scan_id=scheduled_scan_id,
            run_date=run_date,
            time_slot=normalized_slot,
            created_request_id=created_request_id,
            created_at=created_at or _utc_now(),
        )
        with self._lock:
            logs = self._read_run_logs_unlocked()
            logs.append(log)
            self._write_run_logs_unlocked(logs)
        return log

    def list_run_logs(self) -> list[ScheduleRunLog]:
        with self._lock:
            return list(self._read_run_logs_unlocked())

    def _read_schedules_unlocked(self) -> list[ScheduledScan]:
        payload = _read_json_list(self.schedules_path)
        schedules: list[ScheduledScan] = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            try:
                schedules.append(_scheduled_scan_from_json(item))
            except Exception:
                continue
        return schedules

    def _write_schedules_unlocked(self, schedules: list[ScheduledScan]) -> None:
        _write_json_list(self.schedules_path, [asdict(item) for item in schedules])

    def _read_run_logs_unlocked(self) -> list[ScheduleRunLog]:
        payload = _read_json_list(self.run_log_path)
        logs: list[ScheduleRunLog] = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            try:
                logs.append(_run_log_from_json(item))
            except Exception:
                continue
        return logs

    def _write_run_logs_unlocked(self, logs: list[ScheduleRunLog]) -> None:
        _write_json_list(self.run_log_path, [asdict(item) for item in logs])


def list_schedule_slots() -> list[str]:
    return list(SCHEDULE_SLOTS)


def validate_time_slot(time_slot: str) -> str:
    normalized = str(time_slot or "").strip()
    if normalized not in SCHEDULE_SLOTS:
        raise ValueError(f"Invalid schedule time slot: {time_slot}")
    return normalized


def time_slot_for_datetime(value: datetime) -> str:
    minute = 30 if value.minute >= 30 else 0
    return f"{value.hour:02d}:{minute:02d}"


def slot_datetime_for_date(value: datetime, time_slot: str) -> datetime:
    normalized_slot = validate_time_slot(time_slot)
    hour, minute = (int(part) for part in normalized_slot.split(":", 1))
    tzinfo = value.tzinfo or timezone.utc
    return datetime(value.year, value.month, value.day, hour, minute, tzinfo=tzinfo)


def enqueue_scheduled_scans_for_slot(
    *,
    schedule_store: FileScheduleStore,
    scan_store: Any,
    runner: Any,
    agent_registry: Any,
    current_datetime: datetime,
    scanner_config_path: str | Path,
    default_root: str = DEFAULT_SCAN_ROOT,
) -> list[Any]:
    time_slot = time_slot_for_datetime(current_datetime)
    run_date = _run_date(current_datetime)
    created_at = slot_datetime_for_date(current_datetime, time_slot).isoformat()
    created_records: list[Any] = []
    affected_agent_ids: dict[str, None] = {}

    for scheduled_scan in schedule_store.get_due_scheduled_scans(current_datetime):
        if schedule_store.has_run_log(scheduled_scan.id, run_date, time_slot):
            continue
        try:
            agent = agent_registry.get_agent(scheduled_scan.agent_id)
        except AgentRegistryError:
            continue

        record = _create_queued_scheduled_scan(
            scan_store,
            agent_id=agent.id,
            cms_container_id=scheduled_scan.cms_container_id,
            host="",
            root=default_root,
            config_path=str(scanner_config_path),
            label=f"Scheduled {time_slot} {scheduled_scan.cms_container_id}",
            agent_name=agent.name,
            agent_base_url=agent.base_url,
            created_at=created_at,
        )
        schedule_store.add_run_log(
            scheduled_scan_id=scheduled_scan.id,
            run_date=run_date,
            time_slot=time_slot,
            created_request_id=record.scan_id,
        )
        created_records.append(record)
        affected_agent_ids[agent.id] = None

    for agent_id in affected_agent_ids:
        dispatch_next_request_for_agent(scan_store, runner, agent_id)

    return [_fresh_record(scan_store, record) for record in created_records]


def group_schedules_by_slot_and_server(
    schedules: list[ScheduledScan],
) -> dict[str, dict[str, list[ScheduledScan]]]:
    grouped: dict[str, dict[str, list[ScheduledScan]]] = {}
    for item in schedules:
        grouped.setdefault(item.time_slot, {}).setdefault(item.server_id, []).append(item)
    for server_items in grouped.values():
        for items in server_items.values():
            items.sort(key=lambda item: item.cms_container_id)
    return grouped


def _normalize_slot_items(items: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str, str]] = set()
    normalized: list[dict[str, str]] = []
    for item in items:
        server_id = str(item.get("server_id") or "").strip()
        agent_id = str(item.get("agent_id") or server_id).strip()
        container = str(item.get("cms_container_id") or "").strip()
        if not server_id or not agent_id or not container:
            continue
        key = (server_id, agent_id, container)
        if key in seen:
            continue
        seen.add(key)
        normalized.append({"server_id": server_id, "agent_id": agent_id, "cms_container_id": container})
    normalized.sort(key=lambda item: (item["server_id"], item["cms_container_id"]))
    return normalized


def _create_queued_scheduled_scan(
    store: Any,
    *,
    agent_id: str,
    cms_container_id: str,
    host: str,
    root: str,
    config_path: str,
    label: str | None,
    agent_name: str | None,
    agent_base_url: str | None,
    created_at: str,
) -> Any:
    return store.create_scan(
        container=cms_container_id,
        host=host,
        root=root,
        config_path=config_path,
        label=label,
        agent_id=agent_id,
        agent_name=agent_name,
        agent_base_url=agent_base_url,
        status="queued",
        started_at=None,
        created_at=created_at,
    )


def _fresh_record(store: Any, record: Any) -> Any:
    if hasattr(store, "get_scan") and hasattr(record, "scan_id"):
        fresh = store.get_scan(record.scan_id)
        if fresh is not None:
            return fresh
    return record


def _scheduled_scan_from_json(payload: dict[str, Any]) -> ScheduledScan:
    return ScheduledScan(
        id=str(payload.get("id", "")),
        time_slot=validate_time_slot(str(payload.get("time_slot", ""))),
        cms_container_id=str(payload.get("cms_container_id", "")).strip(),
        server_id=str(payload.get("server_id", "")).strip(),
        agent_id=str(payload.get("agent_id", "")).strip(),
        enabled=bool(payload.get("enabled", True)),
        created_at=str(payload.get("created_at", "")),
        updated_at=str(payload.get("updated_at", "")),
    )


def _run_log_from_json(payload: dict[str, Any]) -> ScheduleRunLog:
    return ScheduleRunLog(
        id=str(payload.get("id", "")),
        scheduled_scan_id=str(payload.get("scheduled_scan_id", "")),
        run_date=str(payload.get("run_date", "")),
        time_slot=validate_time_slot(str(payload.get("time_slot", ""))),
        created_request_id=str(payload.get("created_request_id", "")),
        created_at=str(payload.get("created_at", "")),
    )


def _read_json_list(path: Path) -> list[Any]:
    if not path.exists():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    return payload if isinstance(payload, list) else []


def _write_json_list(path: Path, payload: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_suffix(f"{path.suffix}.tmp")
    temp_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    temp_path.replace(path)


def _run_date(value: datetime) -> str:
    return date(value.year, value.month, value.day).isoformat()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


__all__ = [
    "DEFAULT_SCAN_ROOT",
    "FileScheduleStore",
    "ScheduleRunLog",
    "ScheduledScan",
    "SCHEDULE_SLOTS",
    "enqueue_scheduled_scans_for_slot",
    "group_schedules_by_slot_and_server",
    "list_schedule_slots",
    "slot_datetime_for_date",
    "time_slot_for_datetime",
    "validate_time_slot",
]
