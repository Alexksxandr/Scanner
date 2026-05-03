from __future__ import annotations

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

import httpx

from web.schemas import ScanRecord
from web.services.scanner_agent_client import ScannerAgentClient
from web.services.agent_busy import get_agent_current_request, is_agent_busy
from web.services.result_loader import ResultLoader
from web.services.result_store import FileScanResultStore
from web.services.agent_runner import ScannerAgentRunner
from web.services.agent_registry import AgentConfig, AgentRegistry, AgentRegistryError, get_agent, load_agents
from web.services.scan_queue import (
    claim_next_queued_request_for_agent,
    dispatch_next_request_for_agent,
    get_next_queued_request_for_agent,
)


class _FakeAgentClient:
    def __init__(
        self,
        *,
        create_response: dict | None = None,
        status_sequence: list[dict] | None = None,
        result_payload: dict | None = None,
    ) -> None:
        self.create_response = create_response or {"job_id": "job-1", "status": "queued"}
        self.status_sequence = status_sequence or []
        self.result_payload = result_payload or {"job_id": "job-1", "status": "finished", "result": {}}
        self.status_calls = 0
        self.report_content = b"<html><body>agent report</body></html>"

    def create_scan_job(self, **_kwargs):
        return dict(self.create_response)

    def get_job_status(self, _job_id: str):
        index = min(self.status_calls, len(self.status_sequence) - 1)
        self.status_calls += 1
        return dict(self.status_sequence[index])

    def get_job_result(self, _job_id: str):
        return dict(self.result_payload)

    def get_job_report(self, _job_id: str):
        return self.report_content


class _FakeQueueRunner:
    def __init__(self) -> None:
        self.started: list[ScanRecord] = []

    def start_scan(self, record: ScanRecord) -> ScanRecord:
        self.started.append(record)
        return record


def _save_queue_record(
    store: FileScanResultStore,
    *,
    scan_id: str,
    agent_id: str,
    status: str,
    created_at: str,
    container: str = "moodle",
    started_at: str | None = None,
    finished_at: str | None = None,
) -> ScanRecord:
    scan_dir = store.scan_dir(scan_id)
    record = ScanRecord(
        scan_id=scan_id,
        container=container,
        host="",
        root="/bitnami/moodle",
        config_path="/etc/scanner.yml",
        created_at=created_at,
        status=status,
        agent_id=agent_id,
        json_report_path=str(scan_dir / "result.json"),
        html_report_path=str(scan_dir / "result.html"),
        stdout_log_path=str(scan_dir / "stdout.log"),
        stderr_log_path=str(scan_dir / "stderr.log"),
        started_at=started_at,
        finished_at=finished_at,
    )
    store.save_scan(record)
    return record


class WebServicesTests(TestCase):
    def test_agent_busy_returns_false_when_agent_has_no_running_request(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")

            self.assertFalse(is_agent_busy(store, "agent_1"))
            self.assertIsNone(get_agent_current_request(store, "agent_1"))

    def test_agent_busy_returns_true_when_agent_has_running_request(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                container="moodle",
                host="",
                root="/bitnami/moodle",
                config_path="/etc/scanner.yml",
                agent_id="agent_1",
                status="running",
            )

            current = get_agent_current_request(store, "agent_1")

            self.assertTrue(is_agent_busy(store, "agent_1"))
            self.assertIsNotNone(current)
            self.assertEqual(current.id, record.scan_id)

    def test_queued_request_does_not_make_agent_busy(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            store.create_scan(
                container="moodle",
                host="",
                root="/bitnami/moodle",
                config_path="/etc/scanner.yml",
                agent_id="agent_1",
                status="queued",
            )

            self.assertFalse(is_agent_busy(store, "agent_1"))

    def test_completed_request_does_not_make_agent_busy(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            store.create_scan(
                container="moodle",
                host="",
                root="/bitnami/moodle",
                config_path="/etc/scanner.yml",
                agent_id="agent_1",
                status="completed",
            )

            self.assertFalse(is_agent_busy(store, "agent_1"))

    def test_agent_busy_is_scoped_to_agent_id(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            store.create_scan(
                container="moodle",
                host="",
                root="/bitnami/moodle",
                config_path="/etc/scanner.yml",
                agent_id="agent_1",
                status="running",
            )

            self.assertTrue(is_agent_busy(store, "agent_1"))
            self.assertFalse(is_agent_busy(store, "agent_2"))

    def test_queue_returns_next_request_by_fifo_created_at(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            _save_queue_record(store, scan_id="request-3", agent_id="agent_1", status="queued", created_at="2026-04-25T10:02:00+00:00")
            expected = _save_queue_record(
                store,
                scan_id="request-1",
                agent_id="agent_1",
                status="queued",
                created_at="2026-04-25T10:00:00+00:00",
            )
            _save_queue_record(store, scan_id="request-2", agent_id="agent_1", status="queued", created_at="2026-04-25T10:01:00+00:00")

            next_request = get_next_queued_request_for_agent(store, "agent_1")

            self.assertIsNotNone(next_request)
            self.assertEqual(next_request.id, expected.scan_id)

    def test_queue_uses_id_as_tie_breaker_when_created_at_matches(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            created_at = "2026-04-25T10:00:00+00:00"
            _save_queue_record(store, scan_id="request-b", agent_id="agent_1", status="queued", created_at=created_at)
            _save_queue_record(store, scan_id="request-a", agent_id="agent_1", status="queued", created_at=created_at)

            next_request = get_next_queued_request_for_agent(store, "agent_1")

            self.assertIsNotNone(next_request)
            self.assertEqual(next_request.id, "request-a")

    def test_queue_filters_fifo_by_agent_id(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            _save_queue_record(store, scan_id="agent-2-older", agent_id="agent_2", status="queued", created_at="2026-04-25T09:00:00+00:00")
            _save_queue_record(store, scan_id="agent-1-newer", agent_id="agent_1", status="queued", created_at="2026-04-25T10:00:00+00:00")

            next_request = get_next_queued_request_for_agent(store, "agent_1")

            self.assertIsNotNone(next_request)
            self.assertEqual(next_request.id, "agent-1-newer")

    def test_queue_created_at_stays_above_scan_history_priority(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            _save_queue_record(
                store,
                scan_id="history-container-a",
                agent_id="agent_1",
                status="finished",
                created_at="2026-04-20T09:00:00+00:00",
                container="container_a",
                finished_at="2026-04-20T09:30:00+00:00",
            )
            _save_queue_record(
                store,
                scan_id="request-1",
                agent_id="agent_1",
                status="queued",
                created_at="2026-04-25T10:00:00+00:00",
                container="container_a",
            )
            _save_queue_record(
                store,
                scan_id="request-2",
                agent_id="agent_1",
                status="queued",
                created_at="2026-04-25T10:05:00+00:00",
                container="container_b",
            )

            next_request = get_next_queued_request_for_agent(store, "agent_1")

            self.assertIsNotNone(next_request)
            self.assertEqual(next_request.id, "request-1")

    def test_queue_prefers_request_without_history_when_created_at_matches(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            created_at = "2026-04-25T10:00:00+00:00"
            _save_queue_record(
                store,
                scan_id="history-container-a",
                agent_id="agent_1",
                status="completed",
                created_at="2026-04-20T09:00:00+00:00",
                container="container_a",
                finished_at="2026-04-20T09:30:00+00:00",
            )
            _save_queue_record(store, scan_id="request-1", agent_id="agent_1", status="queued", created_at=created_at, container="container_a")
            _save_queue_record(store, scan_id="request-2", agent_id="agent_1", status="queued", created_at=created_at, container="container_b")

            next_request = get_next_queued_request_for_agent(store, "agent_1")

            self.assertIsNotNone(next_request)
            self.assertEqual(next_request.id, "request-2")

    def test_queue_prefers_oldest_last_scan_when_created_at_matches(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            created_at = "2026-04-25T10:00:00+00:00"
            _save_queue_record(
                store,
                scan_id="history-container-a",
                agent_id="agent_1",
                status="finished",
                created_at="2026-04-20T09:00:00+00:00",
                container="container_a",
                finished_at="2026-04-20T09:30:00+00:00",
            )
            _save_queue_record(
                store,
                scan_id="history-container-b",
                agent_id="agent_1",
                status="finished",
                created_at="2026-04-01T09:00:00+00:00",
                container="container_b",
                finished_at="2026-04-01T09:30:00+00:00",
            )
            _save_queue_record(store, scan_id="request-1", agent_id="agent_1", status="queued", created_at=created_at, container="container_a")
            _save_queue_record(store, scan_id="request-2", agent_id="agent_1", status="queued", created_at=created_at, container="container_b")

            next_request = get_next_queued_request_for_agent(store, "agent_1")

            self.assertIsNotNone(next_request)
            self.assertEqual(next_request.id, "request-2")

    def test_queue_uses_id_when_both_requests_have_no_history(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            created_at = "2026-04-25T10:00:00+00:00"
            _save_queue_record(store, scan_id="10", agent_id="agent_1", status="queued", created_at=created_at, container="container_a")
            _save_queue_record(store, scan_id="11", agent_id="agent_1", status="queued", created_at=created_at, container="container_b")

            next_request = get_next_queued_request_for_agent(store, "agent_1")

            self.assertIsNotNone(next_request)
            self.assertEqual(next_request.id, "10")

    def test_queue_uses_id_when_last_scan_at_matches(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            created_at = "2026-04-25T10:00:00+00:00"
            last_scan_at = "2026-04-01T09:30:00+00:00"
            _save_queue_record(
                store,
                scan_id="history-container-a",
                agent_id="agent_1",
                status="finished",
                created_at="2026-04-01T09:00:00+00:00",
                container="container_a",
                finished_at=last_scan_at,
            )
            _save_queue_record(
                store,
                scan_id="history-container-b",
                agent_id="agent_1",
                status="finished",
                created_at="2026-04-01T09:00:00+00:00",
                container="container_b",
                finished_at=last_scan_at,
            )
            _save_queue_record(store, scan_id="10", agent_id="agent_1", status="queued", created_at=created_at, container="container_a")
            _save_queue_record(store, scan_id="11", agent_id="agent_1", status="queued", created_at=created_at, container="container_b")

            next_request = get_next_queued_request_for_agent(store, "agent_1")

            self.assertIsNotNone(next_request)
            self.assertEqual(next_request.id, "10")

    def test_failed_request_does_not_count_as_successful_scan_history(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            created_at = "2026-04-25T10:00:00+00:00"
            _save_queue_record(
                store,
                scan_id="failed-container-a",
                agent_id="agent_1",
                status="failed",
                created_at="2026-04-20T09:00:00+00:00",
                container="container_a",
                finished_at="2026-04-20T09:30:00+00:00",
            )
            _save_queue_record(
                store,
                scan_id="history-container-b",
                agent_id="agent_1",
                status="finished",
                created_at="2026-04-20T09:00:00+00:00",
                container="container_b",
                finished_at="2026-04-20T09:30:00+00:00",
            )
            _save_queue_record(store, scan_id="request-1", agent_id="agent_1", status="queued", created_at=created_at, container="container_a")
            _save_queue_record(store, scan_id="request-2", agent_id="agent_1", status="queued", created_at=created_at, container="container_b")

            next_request = get_next_queued_request_for_agent(store, "agent_1")

            self.assertIsNotNone(next_request)
            self.assertEqual(next_request.id, "request-1")

    def test_queue_history_is_scoped_to_same_container(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            created_at = "2026-04-25T10:00:00+00:00"
            _save_queue_record(
                store,
                scan_id="history-container-a",
                agent_id="agent_1",
                status="finished",
                created_at="2026-04-20T09:00:00+00:00",
                container="container_a",
                finished_at="2026-04-20T09:30:00+00:00",
            )
            _save_queue_record(store, scan_id="request-1", agent_id="agent_1", status="queued", created_at=created_at, container="container_a")
            _save_queue_record(store, scan_id="request-2", agent_id="agent_1", status="queued", created_at=created_at, container="container_b")

            next_request = get_next_queued_request_for_agent(store, "agent_1")

            self.assertIsNotNone(next_request)
            self.assertEqual(next_request.id, "request-2")

    def test_queue_keeps_agent_filter_before_history_priority(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            created_at = "2026-04-25T10:00:00+00:00"
            _save_queue_record(
                store,
                scan_id="history-agent-1-container",
                agent_id="agent_1",
                status="finished",
                created_at="2026-04-20T09:00:00+00:00",
                container="container_a",
                finished_at="2026-04-20T09:30:00+00:00",
            )
            _save_queue_record(store, scan_id="request-agent-1", agent_id="agent_1", status="queued", created_at=created_at, container="container_a")
            _save_queue_record(store, scan_id="request-agent-2", agent_id="agent_2", status="queued", created_at=created_at, container="container_b")

            next_request = get_next_queued_request_for_agent(store, "agent_1")

            self.assertIsNotNone(next_request)
            self.assertEqual(next_request.id, "request-agent-1")

    def test_claim_uses_history_priority_when_agent_is_free(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            created_at = "2026-04-25T10:00:00+00:00"
            _save_queue_record(
                store,
                scan_id="history-container-a",
                agent_id="agent_1",
                status="finished",
                created_at="2026-04-20T09:00:00+00:00",
                container="container_a",
                finished_at="2026-04-20T09:30:00+00:00",
            )
            _save_queue_record(store, scan_id="request-1", agent_id="agent_1", status="queued", created_at=created_at, container="container_a")
            expected = _save_queue_record(store, scan_id="request-2", agent_id="agent_1", status="queued", created_at=created_at, container="container_b")

            claimed = claim_next_queued_request_for_agent(store, "agent_1")

            self.assertIsNotNone(claimed)
            self.assertEqual(claimed.id, expected.scan_id)
            self.assertEqual(store.get_scan(expected.scan_id).status, "running")
            self.assertEqual(store.get_scan("request-1").status, "queued")

    def test_dispatch_uses_history_priority(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            created_at = "2026-04-25T10:00:00+00:00"
            _save_queue_record(
                store,
                scan_id="history-container-a",
                agent_id="agent_1",
                status="finished",
                created_at="2026-04-20T09:00:00+00:00",
                container="container_a",
                finished_at="2026-04-20T09:30:00+00:00",
            )
            _save_queue_record(store, scan_id="request-1", agent_id="agent_1", status="queued", created_at=created_at, container="container_a")
            expected = _save_queue_record(store, scan_id="request-2", agent_id="agent_1", status="queued", created_at=created_at, container="container_b")
            runner = _FakeQueueRunner()

            dispatched = dispatch_next_request_for_agent(store, runner, "agent_1")

            self.assertIsNotNone(dispatched)
            self.assertEqual(dispatched.id, expected.scan_id)
            self.assertEqual([record.scan_id for record in runner.started], [expected.scan_id])

    def test_claim_does_not_start_queued_request_when_agent_is_busy(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            _save_queue_record(store, scan_id="running", agent_id="agent_1", status="running", created_at="2026-04-25T09:00:00+00:00")
            queued = _save_queue_record(store, scan_id="queued", agent_id="agent_1", status="queued", created_at="2026-04-25T10:00:00+00:00")

            claimed = claim_next_queued_request_for_agent(store, "agent_1")

            self.assertIsNone(claimed)
            self.assertEqual(store.get_scan(queued.scan_id).status, "queued")

    def test_claim_starts_next_queued_request_when_agent_is_free(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            queued = _save_queue_record(store, scan_id="queued", agent_id="agent_1", status="queued", created_at="2026-04-25T10:00:00+00:00")

            claimed = claim_next_queued_request_for_agent(store, "agent_1")
            persisted = store.get_scan(queued.scan_id)

            self.assertIsNotNone(claimed)
            self.assertEqual(claimed.id, queued.scan_id)
            self.assertEqual(persisted.status, "running")
            self.assertIsNotNone(persisted.started_at)

    def test_dispatch_after_completed_starts_next_queued_request(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            _save_queue_record(store, scan_id="completed", agent_id="agent_1", status="completed", created_at="2026-04-25T09:00:00+00:00")
            queued = _save_queue_record(store, scan_id="queued", agent_id="agent_1", status="queued", created_at="2026-04-25T10:00:00+00:00")
            runner = _FakeQueueRunner()

            dispatched = dispatch_next_request_for_agent(store, runner, "agent_1")
            persisted = store.get_scan(queued.scan_id)

            self.assertIsNotNone(dispatched)
            self.assertEqual(dispatched.id, queued.scan_id)
            self.assertEqual(persisted.status, "running")
            self.assertEqual([record.scan_id for record in runner.started], [queued.scan_id])

    def test_dispatch_after_failed_starts_next_queued_request(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            _save_queue_record(store, scan_id="failed", agent_id="agent_1", status="failed", created_at="2026-04-25T09:00:00+00:00")
            queued = _save_queue_record(store, scan_id="queued", agent_id="agent_1", status="queued", created_at="2026-04-25T10:00:00+00:00")
            runner = _FakeQueueRunner()

            dispatched = dispatch_next_request_for_agent(store, runner, "agent_1")
            persisted = store.get_scan(queued.scan_id)

            self.assertIsNotNone(dispatched)
            self.assertEqual(dispatched.id, queued.scan_id)
            self.assertEqual(persisted.status, "running")
            self.assertEqual([record.scan_id for record in runner.started], [queued.scan_id])

    def test_dispatch_does_nothing_when_agent_queue_is_empty(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            _save_queue_record(store, scan_id="completed", agent_id="agent_1", status="completed", created_at="2026-04-25T09:00:00+00:00")
            runner = _FakeQueueRunner()

            dispatched = dispatch_next_request_for_agent(store, runner, "agent_1")

            self.assertIsNone(dispatched)
            self.assertEqual(runner.started, [])

    def test_dispatch_does_not_mix_queues_for_different_agents(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            _save_queue_record(store, scan_id="completed-agent-1", agent_id="agent_1", status="completed", created_at="2026-04-25T09:00:00+00:00")
            agent_2 = _save_queue_record(store, scan_id="queued-agent-2", agent_id="agent_2", status="queued", created_at="2026-04-25T08:00:00+00:00")
            runner = _FakeQueueRunner()

            dispatched = dispatch_next_request_for_agent(store, runner, "agent_1")

            self.assertIsNone(dispatched)
            self.assertEqual(store.get_scan(agent_2.scan_id).status, "queued")
            self.assertEqual(runner.started, [])

    def test_agent_registry_loads_yaml_and_selects_agent_by_id(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            config_path = Path(tmp_dir) / "agents.yml"
            config_path.write_text(
                "\n".join(
                    [
                        "agents:",
                        "  - id: local",
                        "    name: Local test agent",
                        "    base_url: http://localhost:8001/",
                        "    description: Local scanner",
                        "  - id: moodle-server-2",
                        "    name: Moodle Server 2",
                        "    base_url: http://192.0.2.51:8001",
                    ]
                ),
                encoding="utf-8",
            )

            agents = load_agents(config_path=config_path)

            self.assertEqual(len(agents), 2)
            self.assertEqual(agents[0].base_url, "http://localhost:8001")
            selected = get_agent("moodle-server-2", agents=agents)
            self.assertEqual(selected.name, "Moodle Server 2")
            self.assertEqual(selected.base_url, "http://192.0.2.51:8001")

    def test_agent_registry_rejects_duplicate_ids_and_invalid_urls(self) -> None:
        with self.assertRaisesRegex(AgentRegistryError, "Duplicate"):
            AgentRegistry(
                [
                    AgentConfig(id="local", name="Local", base_url="http://localhost:8001"),
                    AgentConfig(id="local", name="Duplicate", base_url="http://localhost:8002"),
                ]
            )

        with self.assertRaisesRegex(AgentRegistryError, "valid HTTP URL"):
            AgentRegistry([AgentConfig(id="broken", name="Broken", base_url="localhost:8001")])

    def test_agent_registry_health_uses_selected_agent_base_url(self) -> None:
        checked_urls: list[str] = []

        class _HealthClient:
            def __init__(self, base_url: str) -> None:
                self.base_url = base_url

            def health(self):
                checked_urls.append(self.base_url)
                return {"status": "ok"}

        registry = AgentRegistry(
            [
                AgentConfig(id="server-1", name="Server 1", base_url="http://agent-1:8001"),
                AgentConfig(id="server-2", name="Server 2", base_url="http://agent-2:8001"),
            ],
            client_factory=_HealthClient,
        )

        health = registry.health("server-2")

        self.assertTrue(health.available)
        self.assertEqual(checked_urls, ["http://agent-2:8001"])

    def test_agent_registry_reads_token_env_and_reports_missing_env(self) -> None:
        with patch.dict(os.environ, {"SCANNER_AGENT_SERVER_TOKEN": " env-secret \n"}, clear=False):
            registry = AgentRegistry(
                [
                    AgentConfig(
                        id="server-1",
                        name="Server 1",
                        base_url="http://agent-1:8001",
                        token_env="SCANNER_AGENT_SERVER_TOKEN",
                    )
                ]
            )
            agent = registry.get_agent("server-1")
            self.assertEqual(registry.token_for_agent(agent.id), "env-secret")
            self.assertIsNone(agent.token_error)

        with patch.dict(os.environ, {}, clear=True):
            registry = AgentRegistry(
                [
                    AgentConfig(
                        id="server-1",
                        name="Server 1",
                        base_url="http://agent-1:8001",
                        token_env="SCANNER_AGENT_SERVER_TOKEN",
                    )
                ]
            )
            health = registry.health("server-1")
            self.assertFalse(health.available)
            self.assertIn("Token env variable SCANNER_AGENT_SERVER_TOKEN is not set for agent server-1", health.error or "")
            with self.assertRaisesRegex(AgentRegistryError, "SCANNER_AGENT_SERVER_TOKEN"):
                registry.create_client("server-1")

    def test_agent_registry_reads_token_file_and_reports_file_errors(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            token_file = Path(tmp_dir) / "agent.token"
            token_file.write_text(" file-secret \n", encoding="utf-8")
            registry = AgentRegistry(
                [
                    AgentConfig(
                        id="server-1",
                        name="Server 1",
                        base_url="http://agent-1:8001",
                        token_file=str(token_file),
                    )
                ]
            )
            self.assertEqual(registry.token_for_agent("server-1"), "file-secret")

            missing_file = Path(tmp_dir) / "missing.token"
            missing_registry = AgentRegistry(
                [
                    AgentConfig(
                        id="server-2",
                        name="Server 2",
                        base_url="http://agent-2:8001",
                        token_file=str(missing_file),
                    )
                ]
            )
            with self.assertRaisesRegex(AgentRegistryError, "not readable"):
                missing_registry.token_for_agent("server-2")

            empty_file = Path(tmp_dir) / "empty.token"
            empty_file.write_text("\n", encoding="utf-8")
            empty_registry = AgentRegistry(
                [
                    AgentConfig(
                        id="server-3",
                        name="Server 3",
                        base_url="http://agent-3:8001",
                        token_file=str(empty_file),
                    )
                ]
            )
            with self.assertRaisesRegex(AgentRegistryError, "empty"):
                empty_registry.token_for_agent("server-3")

    def test_agent_registry_token_source_priority(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            token_file = Path(tmp_dir) / "agent.token"
            token_file.write_text("file-secret", encoding="utf-8")
            with patch.dict(os.environ, {"SCANNER_AGENT_PRIORITY_TOKEN": "env-secret"}, clear=False):
                registry = AgentRegistry(
                    [
                        AgentConfig(
                            id="server-1",
                            name="Server 1",
                            base_url="http://agent-1:8001",
                            token_env="SCANNER_AGENT_PRIORITY_TOKEN",
                            token_file=str(token_file),
                            token="inline-secret",
                        ),
                        AgentConfig(
                            id="server-2",
                            name="Server 2",
                            base_url="http://agent-2:8001",
                            token_file=str(token_file),
                            token="inline-secret",
                        ),
                        AgentConfig(
                            id="server-3",
                            name="Server 3",
                            base_url="http://agent-3:8001",
                            token="inline-secret",
                        ),
                    ]
                )

                self.assertEqual(registry.token_for_agent("server-1"), "env-secret")
                self.assertEqual(registry.token_for_agent("server-2"), "file-secret")
                self.assertEqual(registry.token_for_agent("server-3"), "inline-secret")

    def test_agent_registry_rereads_token_sources_for_each_client_creation(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            token_file = Path(tmp_dir) / "agent.token"
            token_file.write_text("file-first", encoding="utf-8")
            created_clients: list[tuple[str, str | None]] = []

            class _Client:
                def __init__(self, base_url: str, *, token: str | None = None) -> None:
                    created_clients.append((base_url, token))

            registry = AgentRegistry(
                [
                    AgentConfig(
                        id="server-1",
                        name="Server 1",
                        base_url="http://agent-1:8001",
                        token_file=str(token_file),
                    )
                ],
                client_factory=_Client,
            )

            registry.create_client("server-1")
            token_file.write_text("file-second", encoding="utf-8")
            registry.create_client("server-1")

            self.assertEqual(created_clients, [("http://agent-1:8001", "file-first"), ("http://agent-1:8001", "file-second")])

    def test_scanner_agent_client_sends_token_to_protected_requests(self) -> None:
        requests: list[dict] = []

        class _FakeHttpxClient:
            def __init__(self, **_kwargs) -> None:
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_args) -> None:
                return None

            def request(self, method, path, json=None, headers=None):
                requests.append({"method": method, "path": path, "json": json, "headers": headers})
                if path.endswith("/report"):
                    return httpx.Response(200, content=b"<html></html>")
                return httpx.Response(200, json={"status": "ok", "job_id": "job-1", "result": {}})

        with patch("web.services.scanner_agent_client.httpx.Client", _FakeHttpxClient):
            client = ScannerAgentClient("http://agent:8001", token=" secret ")
            client.health()
            client.create_scan_job(container="moodle", root="/bitnami/moodle")
            client.get_job_status("job-1")
            client.get_job_result("job-1")
            client.get_job_report("job-1")

        self.assertIsNone(requests[0]["headers"])
        protected_headers = [request["headers"] for request in requests[1:]]
        self.assertEqual(
            protected_headers,
            [{"X-Scanner-Agent-Token": "secret"}] * 4,
        )

    def test_scanner_agent_client_sends_config_text_to_scan_request(self) -> None:
        requests: list[dict] = []

        class _FakeHttpxClient:
            def __init__(self, **_kwargs) -> None:
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_args) -> None:
                return None

            def request(self, method, path, json=None, headers=None):
                requests.append({"method": method, "path": path, "json": json, "headers": headers})
                return httpx.Response(200, json={"status": "ok", "job_id": "job-1"})

        with patch("web.services.scanner_agent_client.httpx.Client", _FakeHttpxClient):
            client = ScannerAgentClient("http://agent:8001")
            client.create_scan_job(
                container="moodle",
                root="/bitnami/moodle",
                config_path="/app/config/scanner.yml",
                config_text="cms:\n  enabled: []\n",
            )

        self.assertEqual(requests[0]["json"]["config_path"], "/app/config/scanner.yml")
        self.assertEqual(requests[0]["json"]["config_text"], "cms:\n  enabled: []\n")

    def test_scanner_agent_client_omits_token_header_when_token_is_missing(self) -> None:
        requests: list[dict] = []

        class _FakeHttpxClient:
            def __init__(self, **_kwargs) -> None:
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_args) -> None:
                return None

            def request(self, method, path, json=None, headers=None):
                requests.append({"headers": headers})
                return httpx.Response(200, json={"status": "ok", "job_id": "job-1", "result": {}})

        with patch("web.services.scanner_agent_client.httpx.Client", _FakeHttpxClient):
            client = ScannerAgentClient("http://agent:8001")
            client.create_scan_job(container="moodle", root="/bitnami/moodle")

        self.assertIsNone(requests[0]["headers"])

    def test_result_store_creates_updates_and_lists_scan_records(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                container="moodle",
                host="http://127.0.0.1:8080",
                root="/srv/moodle",
                config_path="/etc/scanner.yml",
                label="Primary",
                agent_id="moodle-server-1",
                agent_name="Moodle Server 1",
                agent_base_url="http://192.0.2.50:8001",
            )

            self.assertEqual(record.status, "queued")
            self.assertEqual(record.container, "moodle")
            self.assertEqual(record.agent_id, "moodle-server-1")
            self.assertEqual(record.agent_name, "Moodle Server 1")
            self.assertEqual(record.agent_base_url, "http://192.0.2.50:8001")
            self.assertTrue(store.meta_path(record.scan_id).exists())
            self.assertTrue(str(record.html_report_path or "").endswith("result.html"))
            self.assertTrue(Path(record.stdout_log_path or "").exists())
            self.assertTrue(Path(record.stderr_log_path or "").exists())
            meta = json.loads(store.meta_path(record.scan_id).read_text(encoding="utf-8"))
            self.assertEqual(meta["agent_id"], "moodle-server-1")
            self.assertEqual(meta["agent_name"], "Moodle Server 1")
            self.assertEqual(meta["agent_base_url"], "http://192.0.2.50:8001")
            self.assertNotIn("agent_token", meta)
            self.assertNotIn("token", meta)

            updated = store.update_scan(record.scan_id, status="running", started_at="2026-04-09T18:00:00+00:00")
            self.assertEqual(updated.status, "running")
            self.assertEqual(store.get_scan(record.scan_id).status, "running")
            self.assertEqual(len(store.list_scans()), 1)

    def test_result_loader_reads_summary_from_json_report(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                container="moodle",
                host="http://localhost:8080",
                root="/srv/moodle",
                config_path="/etc/scanner.yml",
            )
            Path(record.json_report_path or "").write_text(
                json.dumps(
                    {
                        "status": "ok",
                        "cms_data": {
                            "moodle": [
                                {
                                    "cms_name": "moodle",
                                    "root_path": "/srv/moodle",
                                    "version": "4.5.1",
                                    "components_summary": {
                                        "count_total": 12,
                                        "count_core": 10,
                                        "count_additional": 2,
                                        "count_unknown": 0,
                                    },
                                }
                            ]
                        },
                        "findings": [
                            {
                                "id": "MOODLE-SUSPICIOUS-ENV-FILE",
                                "kind": "suspicious",
                                "message": "Suspicious env file",
                                "severity": "high",
                                "instance_root": "/srv/moodle",
                                "metadata": {"rule": "env"},
                            },
                            {
                                "id": "MOODLE-SUSPICIOUS-FILES-SUMMARY",
                                "kind": "suspicious",
                                "message": "Suspicious summary",
                                "severity": "medium",
                                "metadata": {"is_summary": True, "count_total": 1},
                            },
                        ],
                        "findings_summary": {
                            "count_total": 1,
                            "by_severity": {"high": 1},
                            "by_kind": {"suspicious": 1},
                            "by_rule": {"env": 1},
                        },
                    }
                ),
                encoding="utf-8",
            )

            summary = ResultLoader().load_summary(record)

            self.assertTrue(summary.available)
            self.assertEqual(summary.findings_total, 1)
            self.assertEqual(summary.all_findings_total, 2)
            self.assertEqual(summary.summary_findings_count, 1)
            self.assertEqual(summary.instances_count, 1)
            self.assertEqual(summary.severity_counts["high"], 1)
            self.assertEqual(summary.kind_counts["suspicious"], 1)
            self.assertEqual(summary.instances[0]["component_count"], 12)
            self.assertEqual(summary.top_rules[0], {"key": "env", "count": 1})
            self.assertEqual(summary.result_status, "ok")
            self.assertEqual(summary.target_mode, "unknown")
            self.assertIn('"status": "ok"', summary.raw_json or "")

    def test_result_loader_handles_broken_json_and_missing_report(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                container="moodle",
                host="http://localhost",
                root="/srv/moodle",
                config_path="/etc/scanner.yml",
            )

            missing_summary = ResultLoader().load_summary(record)
            self.assertFalse(missing_summary.available)

            Path(record.json_report_path or "").write_text("{bad json", encoding="utf-8")
            broken_summary = ResultLoader().load_summary(record)
            self.assertFalse(broken_summary.available)
            self.assertIn("corrupted", broken_summary.error or "")

    def test_agent_scan_runner_marks_successful_run_finished(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            scanner_config_path = base_dir / "scanner.yml"
            scanner_config_path.write_text("cms:\n  enabled: []\n", encoding="utf-8")
            store = FileScanResultStore(base_dir / "scans")
            record = store.create_scan(
                container="moodle",
                host="http://localhost:8080",
                root="/bitnami/moodle",
                config_path=str(scanner_config_path),
            )
            client = _FakeAgentClient(
                status_sequence=[
                    {"job_id": "job-1", "status": "running", "started_at": "2026-04-25T10:00:00+00:00", "finished_at": None, "error": None},
                    {"job_id": "job-1", "status": "finished", "started_at": "2026-04-25T10:00:00+00:00", "finished_at": "2026-04-25T10:00:03+00:00", "error": None},
                ],
                result_payload={
                    "job_id": "job-1",
                    "status": "finished",
                    "result": {"status": "ok", "target_mode": "container", "cms_data": {}, "findings": [], "findings_summary": {"count_total": 0}},
                },
            )
            runner = ScannerAgentRunner(
                store=store,
                agent_client=client,
                scanner_config_path=scanner_config_path,
                async_mode=False,
                poll_interval_seconds=0,
            )

            updated = runner.start_scan(record)

            self.assertEqual(updated.status, "finished")
            persisted = store.get_scan(record.scan_id)
            self.assertEqual(persisted.status, "finished")
            self.assertEqual(persisted.agent_job_id, "job-1")
            self.assertTrue(Path(record.json_report_path or "").exists())
            self.assertTrue(Path(record.html_report_path or "").exists())
            self.assertIn("agent report", Path(record.html_report_path or "").read_text(encoding="utf-8"))
            self.assertIn("Downloaded HTML report", Path(record.stdout_log_path or "").read_text(encoding="utf-8"))
            self.assertIn("finished successfully", Path(record.stdout_log_path or "").read_text(encoding="utf-8"))

    def test_agent_scan_runner_sends_current_scanner_config_snapshot(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            scanner_config_path = base_dir / "scanner.yml"
            scanner_config_path.write_text("cms:\n  enabled:\n    - first\n", encoding="utf-8")
            store = FileScanResultStore(base_dir / "scans")
            record = store.create_scan(
                container="moodle",
                host="",
                root="/bitnami/moodle",
                config_path="/app/config/scanner.yml",
            )
            submitted: list[dict] = []

            class _CapturingClient(_FakeAgentClient):
                def create_scan_job(self, **kwargs):
                    submitted.append(kwargs)
                    return super().create_scan_job(**kwargs)

            client = _CapturingClient(
                status_sequence=[
                    {"job_id": "job-1", "status": "finished", "started_at": None, "finished_at": None, "error": None},
                ],
                result_payload={
                    "job_id": "job-1",
                    "status": "finished",
                    "result": {"status": "ok", "target_mode": "container", "cms_data": {}, "findings": [], "findings_summary": {"count_total": 0}},
                },
            )
            runner = ScannerAgentRunner(
                store=store,
                agent_client=client,
                scanner_config_path=scanner_config_path,
                async_mode=False,
                poll_interval_seconds=0,
            )

            scanner_config_path.write_text("cms:\n  enabled:\n    - second\n", encoding="utf-8")
            runner.start_scan(record)

            self.assertEqual(submitted[0]["config_path"], "/app/config/scanner.yml")
            self.assertEqual(submitted[0]["config_text"], "cms:\n  enabled:\n    - second\n")

    def test_agent_scan_runner_prefers_agent_specific_scanner_config_override(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            scanner_config_path = base_dir / "scanner.yml"
            scanner_config_path.write_text("cms:\n  enabled:\n    - global\n", encoding="utf-8")
            overrides_dir = base_dir / "scanner.d"
            overrides_dir.mkdir()
            (overrides_dir / "server-2.yml").write_text("cms:\n  enabled:\n    - server-two\n", encoding="utf-8")
            store = FileScanResultStore(base_dir / "scans")
            record = store.create_scan(
                container="moodle",
                host="",
                root="/bitnami/moodle",
                config_path="/app/config/scanner.yml",
                agent_id="server-2",
                agent_name="Server 2",
                agent_base_url="http://agent-2:8001",
            )
            submitted: list[dict] = []

            class _CapturingClient(_FakeAgentClient):
                def create_scan_job(self, **kwargs):
                    submitted.append(kwargs)
                    return super().create_scan_job(**kwargs)

            client = _CapturingClient(
                status_sequence=[
                    {"job_id": "job-1", "status": "finished", "started_at": None, "finished_at": None, "error": None},
                ],
                result_payload={
                    "job_id": "job-1",
                    "status": "finished",
                    "result": {"status": "ok", "target_mode": "container", "cms_data": {}, "findings": [], "findings_summary": {"count_total": 0}},
                },
            )
            runner = ScannerAgentRunner(
                store=store,
                agent_client=client,
                scanner_config_path=scanner_config_path,
                scanner_config_overrides_dir=overrides_dir,
                async_mode=False,
                poll_interval_seconds=0,
            )

            runner.start_scan(record)

            self.assertEqual(submitted[0]["config_text"], "cms:\n  enabled:\n    - server-two\n")

    def test_agent_scan_runner_dispatches_next_queue_after_successful_run(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                container="moodle",
                host="http://localhost:8080",
                root="/bitnami/moodle",
                config_path="/etc/scanner.yml",
                agent_id="agent_1",
                status="running",
            )
            client = _FakeAgentClient(
                status_sequence=[
                    {"job_id": "job-1", "status": "finished", "started_at": "2026-04-25T10:00:00+00:00", "finished_at": "2026-04-25T10:00:03+00:00", "error": None},
                ],
                result_payload={
                    "job_id": "job-1",
                    "status": "finished",
                    "result": {"status": "ok", "target_mode": "container", "cms_data": {}, "findings": [], "findings_summary": {"count_total": 0}},
                },
            )
            runner = ScannerAgentRunner(store=store, agent_client=client, async_mode=False, poll_interval_seconds=0)

            with patch("web.services.agent_runner.dispatch_next_request_for_agent") as dispatch:
                runner.start_scan(record)

            dispatch.assert_called_once_with(store, runner, "agent_1")

    def test_agent_scan_runner_dispatches_next_queue_after_failed_run(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                container="moodle",
                host="http://localhost:8080",
                root="/bitnami/moodle",
                config_path="/etc/scanner.yml",
                agent_id="agent_1",
                status="running",
            )
            client = _FakeAgentClient(
                status_sequence=[
                    {"job_id": "job-2", "status": "failed", "started_at": "2026-04-25T10:00:00+00:00", "finished_at": "2026-04-25T10:00:01+00:00", "error": "Container not found"},
                ],
            )
            runner = ScannerAgentRunner(store=store, agent_client=client, async_mode=False, poll_interval_seconds=0)

            with patch("web.services.agent_runner.dispatch_next_request_for_agent") as dispatch:
                runner.start_scan(record)

            dispatch.assert_called_once_with(store, runner, "agent_1")

    def test_agent_scan_runner_uses_agent_base_url_from_metadata(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                container="moodle",
                host="http://localhost:8080",
                root="/bitnami/moodle",
                config_path="/etc/scanner.yml",
                agent_id="server-2",
                agent_name="Server 2",
                agent_base_url="http://agent-2:8001",
            )
            created_clients: list[tuple[str, _FakeAgentClient]] = []

            def client_factory(base_url: str) -> _FakeAgentClient:
                client = _FakeAgentClient(
                    status_sequence=[
                        {"job_id": "job-1", "status": "finished", "started_at": "2026-04-25T10:00:00+00:00", "finished_at": "2026-04-25T10:00:03+00:00", "error": None},
                    ],
                    result_payload={
                        "job_id": "job-1",
                        "status": "finished",
                        "result": {"status": "ok", "target_mode": "container", "cms_data": {}, "findings": [], "findings_summary": {"count_total": 0}},
                    },
                )
                created_clients.append((base_url, client))
                return client

            runner = ScannerAgentRunner(store=store, client_factory=client_factory, async_mode=False, poll_interval_seconds=0)

            updated = runner.start_scan(record)

            self.assertEqual(updated.status, "finished")
            self.assertEqual(created_clients[0][0], "http://agent-2:8001")
            persisted = store.get_scan(record.scan_id)
            self.assertEqual(persisted.agent_id, "server-2")
            self.assertEqual(persisted.agent_base_url, "http://agent-2:8001")

    def test_agent_scan_runner_uses_registry_token_for_selected_agent(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                container="moodle",
                host="http://localhost:8080",
                root="/bitnami/moodle",
                config_path="/etc/scanner.yml",
                agent_id="server-2",
                agent_name="Server 2",
                agent_base_url="http://agent-2:8001",
            )
            created_clients: list[tuple[str, str | None]] = []

            def client_factory(base_url: str, *, token: str | None = None) -> _FakeAgentClient:
                created_clients.append((base_url, token))
                return _FakeAgentClient(
                    status_sequence=[
                        {"job_id": "job-1", "status": "finished", "started_at": "2026-04-25T10:00:00+00:00", "finished_at": "2026-04-25T10:00:03+00:00", "error": None},
                    ],
                    result_payload={
                        "job_id": "job-1",
                        "status": "finished",
                        "result": {"status": "ok", "target_mode": "container", "cms_data": {}, "findings": [], "findings_summary": {"count_total": 0}},
                    },
                )

            registry = AgentRegistry(
                [
                    AgentConfig(id="server-2", name="Server 2", base_url="http://agent-2:8001", token="registry-secret"),
                ],
                client_factory=client_factory,
            )
            runner = ScannerAgentRunner(
                store=store,
                agent_registry=registry,
                async_mode=False,
                poll_interval_seconds=0,
            )

            updated = runner.start_scan(record)

            self.assertEqual(updated.status, "finished")
            self.assertEqual(created_clients[0], ("http://agent-2:8001", "registry-secret"))

    def test_agent_scan_runner_rereads_registry_token_between_agent_requests(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            token_file = Path(tmp_dir) / "agent.token"
            token_file.write_text("first-token", encoding="utf-8")
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                container="moodle",
                host="http://localhost:8080",
                root="/bitnami/moodle",
                config_path="/etc/scanner.yml",
                agent_id="server-2",
                agent_name="Server 2",
                agent_base_url="http://agent-2:8001",
            )
            created_tokens: list[str | None] = []

            class _RotatingTokenClient:
                def __init__(self, _base_url: str, *, token: str | None = None) -> None:
                    self.token = token
                    created_tokens.append(token)

                def create_scan_job(self, **_kwargs):
                    token_file.write_text("second-token", encoding="utf-8")
                    return {"job_id": "job-1", "status": "queued"}

                def get_job_status(self, _job_id: str):
                    token_file.write_text("third-token", encoding="utf-8")
                    return {
                        "job_id": "job-1",
                        "status": "finished",
                        "started_at": "2026-04-25T10:00:00+00:00",
                        "finished_at": "2026-04-25T10:00:03+00:00",
                        "error": None,
                    }

                def get_job_result(self, _job_id: str):
                    token_file.write_text("fourth-token", encoding="utf-8")
                    return {
                        "job_id": "job-1",
                        "status": "finished",
                        "result": {"status": "ok", "target_mode": "container", "cms_data": {}, "findings": [], "findings_summary": {"count_total": 0}},
                    }

                def get_job_report(self, _job_id: str):
                    return b"<html><body>agent report</body></html>"

            registry = AgentRegistry(
                [
                    AgentConfig(
                        id="server-2",
                        name="Server 2",
                        base_url="http://agent-2:8001",
                        token_file=str(token_file),
                    )
                ],
                client_factory=_RotatingTokenClient,
            )
            runner = ScannerAgentRunner(
                store=store,
                agent_registry=registry,
                async_mode=False,
                poll_interval_seconds=0,
            )

            updated = runner.start_scan(record)

            self.assertEqual(updated.status, "finished")
            self.assertEqual(created_tokens, ["first-token", "second-token", "third-token", "fourth-token"])

    def test_agent_scan_runner_marks_failed_run_and_keeps_error_message(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                container="moodle",
                host="http://localhost:8080",
                root="/bitnami/moodle",
                config_path="/etc/scanner.yml",
            )
            client = _FakeAgentClient(
                status_sequence=[
                    {"job_id": "job-2", "status": "failed", "started_at": "2026-04-25T10:00:00+00:00", "finished_at": "2026-04-25T10:00:01+00:00", "error": "Container not found"},
                ],
            )
            runner = ScannerAgentRunner(store=store, agent_client=client, async_mode=False, poll_interval_seconds=0)

            updated = runner.start_scan(record)

            self.assertEqual(updated.status, "failed")
            self.assertIn("Container not found", updated.error_message or "")
            self.assertIn("Container not found", Path(record.stderr_log_path or "").read_text(encoding="utf-8"))


if __name__ == "__main__":
    import unittest

    unittest.main()
