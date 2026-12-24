import tempfile
import unittest
from pathlib import Path

from helix.core.config import load_config


class ConfigTests(unittest.TestCase):
    def test_defaults_when_no_files_exist(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(
                environ={"XDG_CONFIG_HOME": tmp, "XDG_DATA_HOME": tmp},
                config_paths=[],
            )
            self.assertEqual(cfg.log_level, "INFO")
            self.assertEqual(cfg.database_path, Path(tmp) / "helix" / "helix.db")
            self.assertEqual(cfg.retention_days, 30)
            self.assertTrue(cfg.diagnostics_enabled)
            self.assertEqual(cfg.ignored_units, ())
            self.assertTrue(cfg.ipc_enabled)
            self.assertIsNotNone(cfg.socket_path)
            self.assertTrue(cfg.daemon_notifications_enabled)
            self.assertEqual(cfg.daemon_notification_min_severity, 3)
            self.assertEqual(cfg.daemon_notification_cooldown, 60.0)
            self.assertEqual(cfg.config_files_loaded, ())

    def test_system_user_and_env_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            sys_cfg = base / "system.toml"
            usr_cfg = base / "user.toml"
            sys_cfg.write_text(
                """
[daemon]
log_level = "WARNING"

[storage]
retention_days = 60

[diagnostics]
enabled = true
ignored_units = ["user@1000.service"]

[notifications]
min_severity = 2
cooldown_seconds = 120
""".strip(),
                encoding="utf-8",
            )
            usr_cfg.write_text(
                """
[daemon]
log_level = "DEBUG"

[storage]
retention_days = 0

[diagnostics]
ignored_units = ["noisy.service", "other.service"]
""".strip(),
                encoding="utf-8",
            )

            cfg = load_config(
                environ={
                    "HELIX_DAEMON_NOTIFICATION_MIN_SEVERITY": "1",
                    "HELIX_IPC_ENABLED": "false",
                },
                config_paths=[sys_cfg, usr_cfg],
            )
            self.assertEqual(cfg.log_level, "DEBUG")
            self.assertIsNone(cfg.retention_days)
            self.assertEqual(cfg.ignored_units, ("noisy.service", "other.service"))
            self.assertEqual(cfg.daemon_notification_min_severity, 1)
            self.assertEqual(cfg.daemon_notification_cooldown, 120.0)
            self.assertFalse(cfg.ipc_enabled)
            self.assertIsNone(cfg.socket_path)
            self.assertEqual(cfg.config_files_loaded, (sys_cfg, usr_cfg))

    def test_default_shipped_config_parses_cleanly(self):
        repo_cfg = Path(__file__).resolve().parents[2] / "config" / "config.toml"
        cfg = load_config(environ={}, config_paths=[repo_cfg])
        self.assertEqual(cfg.log_level, "INFO")
        self.assertEqual(cfg.retention_days, 30)
        self.assertEqual(cfg.config_files_loaded, (repo_cfg,))

    def test_validation_rejects_bad_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.toml"
            bad.write_text("[notifications]\ncooldown_seconds = -1\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(environ={}, config_paths=[bad])

            bad.write_text("diagnostics = 'not-a-table'\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(environ={}, config_paths=[bad])

            with self.assertRaises(ValueError):
                load_config(
                    environ={"HELIX_DAEMON_NOTIFICATION_COOLDOWN": "nan"},
                    config_paths=[],
                )
            with self.assertRaises(ValueError):
                load_config(
                    environ={"HELIX_RETENTION_DAYS": "-5"},
                    config_paths=[],
                )

            env_cfg = load_config(
                environ={"HELIX_IGNORED_UNITS": "a.service, b.service"},
                config_paths=[],
            )
            self.assertEqual(env_cfg.ignored_units, ("a.service", "b.service"))


if __name__ == "__main__":
    unittest.main()
