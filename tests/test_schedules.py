from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from fastapi.testclient import TestClient

from web.app import create_app
from web.services.agent_registry import AgentConfig, AgentRegistry
from web.services.result_loader import ResultLoader
from web.services.result_store import FileScanResultStore
from web.services.schedules import FileScheduleStore, enqueue_scheduled_scans_for_slot, list_schedule_slots


class _FakeRunner:
    def __init__(self) -> None:
        self.started = []

    def start_scan(self, record):
        self.started.append(record)
        return record


class ScheduleTests(TestCase):
    def test_schedule_page_contains_48_slots(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            app, _store, _schedule_store, _runner = _build_app(Path(tmp_dir))
            response = TestClient(app).get("/schedules")

            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.text.count('data-slot-row="'), 48)
            self.assertIn("00:00", response.text)
            self.assertIn("23:30", response.text)
            self.assertEqual(len(list_schedule_slots()), 48)

    def test_can_save_empty_slot_and_show_saved_containers(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            app, _store, schedule_store, _runner = _build_app(Path(tmp_dir))
            client = TestClient(app)

            response = client.post(
                "/schedules/03:30",
                data={"containers__server-1": "CMS-1\nCMS-2"},
                follow_redirects=True,
            )

            self.assertEqual(response.status_code, 200)
            saved = schedule_store.get_schedule_for_slot("03:30")
            self.assertEqual([item.cms_container_id for item in saved], ["CMS-1", "CMS-2"])
            self.assertIn("<strong>server-1:</strong>", response.text)
            self.assertIn("CMS-1, CMS-2", response.text)

    def test_slot_can_contain_multiple_containers_for_one_server(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            app, _store, schedule_store, _runner = _build_app(Path(tmp_dir))

            TestClient(app).post(
                "/schedules/00:00",
                data={"containers__server-1": "CMS-1, CMS-2\nCMS-3"},
                follow_redirects=True,
            )

            saved = schedule_store.get_schedule_for_slot("00:00")
            self.assertEqual([item.cms_container_id for item in saved], ["CMS-1", "CMS-2", "CMS-3"])

    def test_slot_can_contain_containers_for_multiple_servers(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            app, _store, schedule_store, _runner = _build_app(Path(tmp_dir))
            client = TestClient(app)

            response = client.post(
                "/schedules/03:30",
                data={"containers__server-1": "CMS-1", "containers__server-2": "CMS-4"},
                follow_redirects=True,
            )

            saved = schedule_store.get_schedule_for_slot("03:30")
            self.assertEqual([(item.server_id, item.cms_container_id) for item in saved], [("server-1", "CMS-1"), ("server-2", "CMS-4")])
            self.assertIn("<strong>server-1:</strong>", response.text)
            self.assertIn("<strong>server-2:</strong>", response.text)

    def test_due_schedule_creates_regular_scan_request(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            store = FileScanResultStore(base_dir / "scans")
            schedule_store = FileScheduleStore(base_dir / "schedules")
            runner = _FakeRunner()
            registry = _registry()
            schedule_store.save_schedule_for_slot(
                "03:30",
                [{"server_id": "server-1", "agent_id": "server-1", "cms_container_id": "CMS-1"}],
            )

            created = enqueue_scheduled_scans_for_slot(
                schedule_store=schedule_store,
                scan_store=store,
                runner=runner,
                agent_registry=registry,
                current_datetime=datetime(2026, 5, 2, 3, 30, tzinfo=timezone.utc),
                scanner_config_path=base_dir / "scanner.yml",
            )

            self.assertEqual(len(created), 1)
            record = store.get_scan(created[0].scan_id)
            self.assertEqual(record.container, "CMS-1")
            self.assertEqual(record.agent_id, "server-1")
            self.assertEqual(record.config_path, str(base_dir / "scanner.yml"))

    def test_scheduled_scan_runs_immediately_when_agent_is_free(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            store = FileScanResultStore(base_dir / "scans")
            schedule_store = FileScheduleStore(base_dir / "schedules")
            runner = _FakeRunner()
            schedule_store.save_schedule_for_slot(
                "03:30",
                [{"server_id": "server-1", "agent_id": "server-1", "cms_container_id": "CMS-1"}],
            )

            created = _enqueue(schedule_store, store, runner, base_dir)

            self.assertEqual(created[0].status, "running")
            self.assertEqual([record.scan_id for record in runner.started], [created[0].scan_id])

    def test_scheduled_scan_is_queued_when_agent_is_busy(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            store = FileScanResultStore(base_dir / "scans")
            schedule_store = FileScheduleStore(base_dir / "schedules")
            runner = _FakeRunner()
            store.create_scan(
                container="CMS-busy",
                host="",
                root="/bitnami/moodle",
                config_path="/etc/scanner.yml",
                agent_id="server-1",
                status="running",
            )
            schedule_store.save_schedule_for_slot(
                "03:30",
                [{"server_id": "server-1", "agent_id": "server-1", "cms_container_id": "CMS-1"}],
            )

            created = _enqueue(schedule_store, store, runner, base_dir)

            self.assertEqual(created[0].status, "queued")
            self.assertEqual(runner.started, [])

    def test_scheduled_scans_from_same_slot_share_created_at(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            store = FileScanResultStore(base_dir / "scans")
            schedule_store = FileScheduleStore(base_dir / "schedules")
            runner = _FakeRunner()
            schedule_store.save_schedule_for_slot(
                "03:30",
                [
                    {"server_id": "server-1", "agent_id": "server-1", "cms_container_id": "CMS-1"},
                    {"server_id": "server-1", "agent_id": "server-1", "cms_container_id": "CMS-2"},
                ],
            )

            created = _enqueue(schedule_store, store, runner, base_dir)

            self.assertEqual(len(created), 2)
            self.assertEqual({record.created_at for record in created}, {"2026-05-02T03:30:00+00:00"})

    def test_scheduled_batch_dispatch_uses_history_priority_for_first_scan(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            store = FileScanResultStore(base_dir / "scans")
            schedule_store = FileScheduleStore(base_dir / "schedules")
            runner = _FakeRunner()
            previous = store.create_scan(
                container="moodle",
                host="",
                root="/bitnami/moodle",
                config_path="/etc/scanner.yml",
                agent_id="server-1",
                status="finished",
            )
            store.update_scan(previous.scan_id, finished_at="2026-05-02T12:57:59+00:00")
            schedule_store.save_schedule_for_slot(
                "13:00",
                [
                    {"server_id": "server-1", "agent_id": "server-1", "cms_container_id": "moodle"},
                    {"server_id": "server-1", "agent_id": "server-1", "cms_container_id": "moodle-3"},
                    {"server_id": "server-1", "agent_id": "server-1", "cms_container_id": "moodle-4"},
                    {"server_id": "server-1", "agent_id": "server-1", "cms_container_id": "moodle-5"},
                ],
            )

            created = enqueue_scheduled_scans_for_slot(
                schedule_store=schedule_store,
                scan_store=store,
                runner=runner,
                agent_registry=_registry(),
                current_datetime=datetime(2026, 5, 2, 13, 0, tzinfo=timezone.utc),
                scanner_config_path=base_dir / "scanner.yml",
            )

            scheduled_records = [record for record in created if record.created_at == "2026-05-02T13:00:00+00:00"]
            self.assertEqual(len(scheduled_records), 4)
            self.assertEqual(len(runner.started), 1)
            self.assertNotEqual(runner.started[0].container, "moodle")
            self.assertEqual(
                {record.container for record in scheduled_records if record.status == "running"},
                {runner.started[0].container},
            )
            self.assertEqual(
                [record.status for record in scheduled_records if record.container == "moodle"],
                ["queued"],
            )

    def test_repeated_scheduler_run_does_not_create_duplicates(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            store = FileScanResultStore(base_dir / "scans")
            schedule_store = FileScheduleStore(base_dir / "schedules")
            runner = _FakeRunner()
            schedule_store.save_schedule_for_slot(
                "03:30",
                [{"server_id": "server-1", "agent_id": "server-1", "cms_container_id": "CMS-1"}],
            )

            first = _enqueue(schedule_store, store, runner, base_dir)
            second = _enqueue(schedule_store, store, runner, base_dir)

            self.assertEqual(len(first), 1)
            self.assertEqual(second, [])
            self.assertEqual(len(store.list_scans()), 1)
            self.assertEqual(len(schedule_store.list_run_logs()), 1)

    def test_delete_slot_removes_schedule_and_prevents_enqueue(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            app, store, schedule_store, runner = _build_app(Path(tmp_dir))
            client = TestClient(app)
            client.post(
                "/schedules/03:30",
                data={"containers__server-1": "CMS-1"},
                follow_redirects=True,
            )

            response = client.post("/schedules/03:30/delete", follow_redirects=True)
            created = _enqueue(schedule_store, store, runner, Path(tmp_dir))

            self.assertEqual(response.status_code, 200)
            self.assertEqual(schedule_store.get_schedule_for_slot("03:30"), [])
            self.assertEqual(created, [])
            self.assertNotIn("CMS-1", response.text)


def _registry() -> AgentRegistry:
    return AgentRegistry(
        [
            AgentConfig(id="server-1", name="Server 1", base_url="http://agent-1:8001"),
            AgentConfig(id="server-2", name="Server 2", base_url="http://agent-2:8001"),
        ]
    )


def _build_app(base_dir: Path):
    store = FileScanResultStore(base_dir / "scans")
    schedule_store = FileScheduleStore(base_dir / "schedules")
    runner = _FakeRunner()
    app = create_app(
        store=store,
        loader=ResultLoader(),
        runner=runner,
        agent_registry=_registry(),
        schedule_store=schedule_store,
        enable_schedule_runner=False,
    )
    return app, store, schedule_store, runner


def _enqueue(schedule_store: FileScheduleStore, store: FileScanResultStore, runner: _FakeRunner, base_dir: Path):
    return enqueue_scheduled_scans_for_slot(
        schedule_store=schedule_store,
        scan_store=store,
        runner=runner,
        agent_registry=_registry(),
        current_datetime=datetime(2026, 5, 2, 3, 30, tzinfo=timezone.utc),
        scanner_config_path=base_dir / "scanner.yml",
    )
