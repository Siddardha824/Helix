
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


if __name__ == "__main__":
    unittest.main()
