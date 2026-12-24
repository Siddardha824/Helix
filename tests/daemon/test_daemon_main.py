import logging
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from helix.daemon.main import (
    configure_logging,
    get_daemon_notification_cooldown,
    get_daemon_notification_min_severity,
    get_daemon_notifications_enabled,
    get_database_path,
    get_diagnostics_enabled,
    get_ipc_enabled,
    get_retention_days,
    main,
)

class DatabasePathTests(unittest.TestCase):

    def test_default_database_path(self):
        path = get_database_path({})

        self.assertEqual(
            path,
            Path.home() / ".local" / "share" / "helix" / "helix.db",
        )

    def test_xdg_data_home_is_respected(self):
        path = get_database_path({
            "XDG_DATA_HOME": "/tmp/test-data",
        })

        self.assertEqual(
            path,
            Path("/tmp/test-data/helix/helix.db"),
        )

    def test_custom_database_path_is_respected(self):
        path = get_database_path({
            "HELIX_DATABASE_PATH": "/tmp/custom/helix.db",
            "XDG_DATA_HOME": "/tmp/ignored",
        })

        self.assertEqual(
            path,
            Path("/tmp/custom/helix.db"),
        )

    def test_custom_database_path_expands_home(self):
        path = get_database_path({
            "HELIX_DATABASE_PATH": "~/helix.db",
        })

        self.assertEqual(
            path,
            Path.home() / "helix.db",
        )


class LoggingConfigurationTests(unittest.TestCase):

    def test_default_log_level(self):
        with patch("helix.daemon.main.logging.basicConfig") as mock_config:
            configure_logging({})

        self.assertEqual(
            mock_config.call_args.kwargs["level"],
            logging.INFO,
        )

    def test_custom_log_level(self):
        with patch("helix.daemon.main.logging.basicConfig") as mock_config:
            configure_logging({
                "HELIX_LOG_LEVEL": "debug",
            })

        self.assertEqual(
            mock_config.call_args.kwargs["level"],
            logging.DEBUG,
        )

    def test_invalid_log_level_raises(self):
        with self.assertRaises(ValueError):
            configure_logging({
                "HELIX_LOG_LEVEL": "INVALID",
            })


class DaemonMainTests(unittest.TestCase):

    def test_retention_days_and_diagnostics_config(self):
        self.assertEqual(get_retention_days({}), 30)
        self.assertIsNone(get_retention_days({"HELIX_RETENTION_DAYS": "0"}))
        self.assertEqual(get_retention_days({"HELIX_RETENTION_DAYS": "14"}), 14)
        with self.assertRaises(ValueError):
            get_retention_days({"HELIX_RETENTION_DAYS": "-1"})

        self.assertTrue(get_diagnostics_enabled({}))
        self.assertFalse(get_diagnostics_enabled({"HELIX_DIAGNOSTICS_ENABLED": "off"}))
        with self.assertRaises(ValueError):
            get_diagnostics_enabled({"HELIX_DIAGNOSTICS_ENABLED": "maybe"})

    def test_default_ipc_and_daemon_notification_config(self):
        self.assertTrue(get_ipc_enabled({}))
        self.assertTrue(get_daemon_notifications_enabled({}))
        self.assertEqual(get_daemon_notification_min_severity({}), 3)
        self.assertEqual(get_daemon_notification_cooldown({}), 60.0)

    def test_custom_ipc_and_daemon_notification_config(self):
        env = {
            "HELIX_IPC_ENABLED": "false",
            "HELIX_DAEMON_NOTIFICATIONS_ENABLED": "0",
            "HELIX_DAEMON_NOTIFICATION_MIN_SEVERITY": "2",
            "HELIX_DAEMON_NOTIFICATION_COOLDOWN": "15.5",
        }

        self.assertFalse(get_ipc_enabled(env))
        self.assertFalse(get_daemon_notifications_enabled(env))
        self.assertEqual(get_daemon_notification_min_severity(env), 2)
        self.assertEqual(get_daemon_notification_cooldown(env), 15.5)

    def test_invalid_ipc_and_daemon_notification_config_raises(self):
        with self.assertRaises(ValueError):
            get_ipc_enabled({
                "HELIX_IPC_ENABLED": "maybe",
            })

        with self.assertRaises(ValueError):
            get_daemon_notifications_enabled({
                "HELIX_DAEMON_NOTIFICATIONS_ENABLED": "maybe",
            })

        with self.assertRaises(ValueError):
            get_daemon_notification_min_severity({
                "HELIX_DAEMON_NOTIFICATION_MIN_SEVERITY": "9",
            })

        with self.assertRaises(ValueError):
            get_daemon_notification_cooldown({
                "HELIX_DAEMON_NOTIFICATION_COOLDOWN": "-5",
            })

        with self.assertRaises(ValueError):
            get_daemon_notification_cooldown({
                "HELIX_DAEMON_NOTIFICATION_COOLDOWN": "nan",
            })

        with self.assertRaises(ValueError):
            get_daemon_notification_cooldown({
                "HELIX_DAEMON_NOTIFICATION_COOLDOWN": "inf",
            })

    @patch("helix.daemon.main.DaemonSupervisor")
    @patch("helix.daemon.main.configure_logging")
    @patch("helix.daemon.main.get_database_path")
    def test_successful_startup_and_shutdown(
        self,
        mock_get_path,
        mock_configure_logging,
        mock_supervisor_class,
    ):
        with tempfile.TemporaryDirectory() as temp_dir:
            database_path = Path(temp_dir) / "data" / "helix.db"
            mock_get_path.return_value = database_path

            supervisor = MagicMock()
            mock_supervisor_class.return_value = supervisor

            result = main()

            self.assertEqual(result, 0)
            self.assertTrue(database_path.parent.is_dir())

            mock_supervisor_class.assert_called_once()
            kwargs = mock_supervisor_class.call_args.kwargs
            self.assertEqual(kwargs["database_path"], database_path)
            self.assertEqual(kwargs["retention_days"], 30)
            self.assertTrue(kwargs["enable_diagnostics"])
            self.assertTrue(kwargs["enable_ipc"])
            self.assertTrue(kwargs["enable_daemon_notifications"])
            self.assertEqual(kwargs["daemon_notification_min_severity"], 3)
            self.assertEqual(kwargs["daemon_notification_cooldown"], 60.0)
            supervisor.run.assert_called_once()

    @patch("helix.daemon.main.configure_logging")
    def test_invalid_configuration_returns_two(
        self,
        mock_configure_logging,
    ):
        mock_configure_logging.side_effect = ValueError(
            "Invalid log level"
        )

        result = main()

        self.assertEqual(result, 2)

    @patch("helix.daemon.main.DaemonSupervisor")
    @patch("helix.daemon.main.configure_logging")
    @patch("helix.daemon.main.get_database_path")
    def test_runtime_failure_returns_one(
        self,
        mock_get_path,
        mock_configure_logging,
        mock_supervisor_class,
    ):
        with tempfile.TemporaryDirectory() as temp_dir:
            mock_get_path.return_value = (
                Path(temp_dir) / "helix.db"
            )

            supervisor = MagicMock()
            supervisor.run.side_effect = RuntimeError(
                "Startup failed"
            )
            mock_supervisor_class.return_value = supervisor

            result = main()

        self.assertEqual(result, 1)


if __name__ == "__main__":
    unittest.main()
