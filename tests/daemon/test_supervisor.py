
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from helix.daemon.supervisor import DaemonSupervisor


class DaemonSupervisorTests(unittest.TestCase):

    def setUp(self):
        self.database = MagicMock()
        self.manager = MagicMock()
        self.manager.stop.return_value = True

        self.database_factory = MagicMock(
            return_value=self.database
        )

        self.manager_factory = MagicMock(
            return_value=self.manager
        )

        self.supervisor = DaemonSupervisor(
            database_path=Path("/tmp/helix-test.db"),
            database_factory=self.database_factory,
            collector_manager_factory=self.manager_factory,
            retention_days=None,
            enable_diagnostics=False,
            enable_ipc=False,
            enable_daemon_notifications=False,
        )

    def test_initial_state(self):
        self.assertFalse(self.supervisor.running)
        self.assertFalse(self.supervisor.shutdown_complete)
        self.assertIsNone(self.supervisor.database)
        self.assertIsNone(self.supervisor.collector_manager)

    def test_request_shutdown(self):
        self.supervisor.request_shutdown()

        self.assertTrue(
            self.supervisor.stop_event.is_set()
        )

    def test_negative_shutdown_timeout_raises(self):
        with self.assertRaises(ValueError):
            DaemonSupervisor(
                database_path="/tmp/helix-test.db",
                shutdown_timeout=-1,
            )

    def test_shutdown_stops_manager_before_closing_database(self):
        self.supervisor.database = self.database
        self.supervisor.collector_manager = self.manager

        self.supervisor._shutdown()

        self.manager.stop.assert_called_once_with(
            timeout=30.0
        )

        self.database.close.assert_called_once()

        self.assertIsNone(self.supervisor.database)
        self.assertTrue(self.supervisor.shutdown_complete)

    def test_database_not_closed_if_collectors_fail_to_stop(self):
        self.manager.stop.return_value = False

        self.supervisor.database = self.database
        self.supervisor.collector_manager = self.manager

        self.supervisor._shutdown()

        self.database.close.assert_not_called()

        self.assertIs(
            self.supervisor.database,
            self.database,
        )

        self.assertFalse(
            self.supervisor.shutdown_complete
        )

    def test_shutdown_without_initialized_components(self):
        self.supervisor._shutdown()

        self.assertTrue(
            self.supervisor.shutdown_complete
        )

    def test_run_starts_components_and_waits_for_shutdown(self):
        def stop_after_start():
            self.supervisor.request_shutdown()

        self.manager.start.side_effect = stop_after_start

        self.supervisor.run()

        self.database_factory.assert_called_once()
        self.manager_factory.assert_called_once_with(
            database=self.database
        )
        self.manager.start.assert_called_once()
        self.manager.stop.assert_called_once()

        self.database.close.assert_called_once()

        self.assertTrue(
            self.supervisor.shutdown_complete
        )
        self.assertFalse(self.supervisor.running)

    def test_run_guards_against_double_start_and_restart(self):
        self.supervisor._running = True
        with self.assertRaises(RuntimeError):
            self.supervisor.run()

        self.supervisor._running = False
        self.supervisor._shutdown_complete = True
        with self.assertRaises(RuntimeError):
            self.supervisor.run()

    def test_run_handles_startup_failure_and_shuts_down(self):
        self.manager.start.side_effect = RuntimeError("collector boom")

        with self.assertRaises(RuntimeError):
            self.supervisor.run()

        self.manager.stop.assert_called_once()
        self.database.close.assert_called_once()
        self.assertTrue(self.supervisor.shutdown_complete)
        self.assertFalse(self.supervisor.running)

    def test_get_daemon_status_reflects_components(self):
        status = self.supervisor._get_daemon_status()
        self.assertEqual(
            status,
            {
                "running": False,
                "collectors_running": False,
                "retention_enabled": False,
                "diagnostics_enabled": False,
                "daemon_notifications_enabled": False,
            },
        )

        self.manager.is_running = True
        self.supervisor.collector_manager = self.manager
        self.supervisor.retention_worker = MagicMock()
        self.supervisor.diagnostics_worker = MagicMock()
        self.supervisor.notifier = MagicMock()
        self.assertEqual(
            self.supervisor._get_daemon_status(),
            {
                "running": False,
                "collectors_running": True,
                "retention_enabled": True,
                "diagnostics_enabled": True,
                "daemon_notifications_enabled": True,
            },
        )

    def test_handle_new_alert_isolates_ipc_and_notifier_errors(self):
        from helix.storage.alerts import AlertMatch

        ipc = MagicMock()
        ipc.broadcast_alert.side_effect = RuntimeError("ipc down")
        notifier = MagicMock()
        notifier.notify_alert.side_effect = RuntimeError("dbus down")
        self.supervisor.ipc_server = ipc
        self.supervisor.notifier = notifier

        match = AlertMatch(
            rule_id="kernel.hardware",
            severity=2,
            title="OOM",
            summary="killed",
            timestamp_us=1_000,
            unit="kernel",
        )
        # Should not raise even when both fan-out targets fail.
        self.supervisor._handle_new_alert(1, match)
        ipc.broadcast_alert.assert_called_once_with(1, match)
        notifier.notify_alert.assert_called_once_with(1, match)

    def test_database_not_closed_if_other_components_fail_to_stop(self):
        for attr in ("retention_worker", "diagnostics_worker", "ipc_server"):
            supervisor = DaemonSupervisor(
                database_path=Path("/tmp/helix-test.db"),
                database_factory=self.database_factory,
                collector_manager_factory=self.manager_factory,
                retention_days=None,
                enable_diagnostics=False,
                enable_ipc=False,
                enable_daemon_notifications=False,
            )
            db = MagicMock()
            failing = MagicMock()
            failing.stop.return_value = False
            supervisor.database = db
            setattr(supervisor, attr, failing)

            supervisor._shutdown()

            db.close.assert_not_called()
            self.assertFalse(supervisor.shutdown_complete)
            with self.assertRaises(RuntimeError):
                supervisor.run()

    def test_status_reports_disabled_notifier_object(self):
        notifier = MagicMock()
        notifier.enabled = False
        self.supervisor.notifier = notifier
        self.assertFalse(self.supervisor._get_daemon_status()["daemon_notifications_enabled"])


if __name__ == "__main__":
    unittest.main()
