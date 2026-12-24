import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from helix.core.events import SystemEvent
from helix.diagnostics.engine import (
    DIAGNOSTICS_CHECKPOINT_NAME,
    DIAGNOSTICS_MIN_TIMESTAMP_KEY,
    DiagnosticsEngine,
    DiagnosticsWorker,
)
from helix.diagnostics.rules import (
    AuthFailureRule,
    HighSeverityRule,
    KernelHardwareRule,
    ServiceCrashLoopRule,
    default_rules,
)
from helix.storage.alerts import AlertStore
from helix.storage.database import Database


class DiagnosticRuleTests(unittest.TestCase):
    def test_kernel_hardware_rule_detects_oom(self):
        rule = KernelHardwareRule()
        match = rule.evaluate({
            "id": 10,
            "unit": "kernel",
            "comm": "kernel",
            "priority": 3,
            "timestamp_us": 5_000,
            "message": "Out of memory: Killed process 999 (python)",
        })
        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.rule_id, "kernel.hardware")
        self.assertEqual(match.severity, 2)

    def test_kernel_hardware_rule_all_patterns(self):
        rule = KernelHardwareRule()
        cases = [
            ("blk_update_request: I/O error, dev sda", 2, "Disk / Filesystem I/O Error"),
            ("Kernel panic - not syncing", 1, "Kernel Fault / Crash"),
            ("CPU0: Package temperature above threshold", 3, "Thermal Throttling Detected"),
            ("amdgpu: GPU reset begin!", 2, "GPU Hang or Driver Reset"),
        ]
        for msg, expected_sev, expected_title in cases:
            match = rule.evaluate({
                "id": 1,
                "unit": "kernel",
                "priority": 4,
                "timestamp_us": 1_000,
                "message": msg,
            })
            self.assertIsNotNone(match, msg)
            assert match is not None
            self.assertEqual(match.severity, expected_sev)
            self.assertEqual(match.title, expected_title)

    def test_kernel_hardware_rule_preserves_emergency_priority_zero(self):
        rule = KernelHardwareRule()
        match = rule.evaluate({
            "id": 1,
            "unit": "kernel",
            "priority": 0,
            "timestamp_us": 1_000,
            "message": "Out of memory: Killed process 1",
        })
        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.severity, 0)

    def test_kernel_hardware_rule_skips_low_or_missing_priority_non_kernel(self):
        rule = KernelHardwareRule()
        self.assertIsNone(rule.evaluate({
            "unit": "app.service",
            "comm": "app",
            "pid": 42,
            "priority": 6,
            "timestamp_us": 1_000,
            "message": "Out of memory simulation in info log",
        }))
        self.assertIsNone(rule.evaluate({
            "unit": "app.service",
            "comm": "app",
            "pid": 42,
            "priority": None,
            "timestamp_us": 1_000,
            "message": "Out of memory without priority",
        }))
        # Kernel event with priority=None still matches with rule default severity.
        match = rule.evaluate({
            "pid": 0,
            "priority": None,
            "timestamp_us": 1_000,
            "message": "Out of memory: Killed process 7",
        })
        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.severity, 2)
        self.assertEqual(match.unit, "kernel")

    def test_service_crash_loop_triggers_at_threshold(self):
        rule = ServiceCrashLoopRule(threshold=3, window_seconds=60)
        base_us = 1_000_000_000

        for i in range(2):
            result = rule.evaluate({
                "id": i + 1,
                "unit": "docker.service",
                "timestamp_us": base_us + i * 10_000_000,
                "message": "docker.service: Failed with result 'exit-code'.",
            })
            self.assertIsNone(result)

        third = rule.evaluate({
            "id": 3,
            "unit": "docker.service",
            "timestamp_us": base_us + 20_000_000,
            "message": "docker.service: Failed with result 'exit-code'.",
        })
        self.assertIsNotNone(third)
        assert third is not None
        self.assertEqual(third.rule_id, "systemd.crash_loop")

    def test_service_crash_loop_window_expiry_and_validation(self):
        with self.assertRaises(ValueError):
            ServiceCrashLoopRule(threshold=1)
        with self.assertRaises(ValueError):
            ServiceCrashLoopRule(window_seconds=0)

        rule = ServiceCrashLoopRule(threshold=3, window_seconds=10)
        # Missing unit is ignored.
        self.assertIsNone(rule.evaluate({
            "timestamp_us": 1_000_000,
            "message": "Entered failed state",
        }))
        # Events spread beyond the 10s window do not trigger.
        self.assertIsNone(rule.evaluate({
            "unit": "foo.service",
            "timestamp_us": 0,
            "message": "Scheduled restart job",
        }))
        self.assertIsNone(rule.evaluate({
            "unit": "foo.service",
            "timestamp_us": 20_000_000,
            "message": "Scheduled restart job",
        }))
        self.assertIsNone(rule.evaluate({
            "unit": "foo.service",
            "timestamp_us": 25_000_000,
            "message": "Main process exited, code=exited, status=1/FAILURE",
        }))

    def test_auth_failure_rule_triggers_at_threshold(self):
        rule = AuthFailureRule(threshold=3, window_seconds=60)
        base_us = 1_000_000_000

        matches = [
            rule.evaluate({
                "id": i + 1,
                "unit": "sshd.service",
                "timestamp_us": base_us + i * 5_000_000,
                "message": "Failed password for invalid user root",
            })
            for i in range(3)
        ]
        self.assertIsNone(matches[0])
        self.assertIsNone(matches[1])
        self.assertIsNotNone(matches[2])
        assert matches[2] is not None
        self.assertEqual(matches[2].rule_id, "security.auth_failure")

    def test_auth_failure_rule_window_fallback_and_validation(self):
        with self.assertRaises(ValueError):
            AuthFailureRule(threshold=1)
        with self.assertRaises(ValueError):
            AuthFailureRule(window_seconds=-5)

        rule = AuthFailureRule(threshold=2, window_seconds=10)
        # Falls back to 'auth' when unit and comm are missing.
        self.assertIsNone(rule.evaluate({
            "timestamp_us": 0,
            "message": "authentication failure; logname=root",
        }))
        # Outside window -> expires first event.
        self.assertIsNone(rule.evaluate({
            "timestamp_us": 20_000_000,
            "message": "3 incorrect password attempts",
        }))
        match = rule.evaluate({
            "timestamp_us": 25_000_000,
            "message": "Failed password for bob",
        })
        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.unit, "auth")

    def test_high_severity_rule_and_template_normalization(self):
        with self.assertRaises(ValueError):
            HighSeverityRule(max_priority=8)

        rule = HighSeverityRule(max_priority=3)
        self.assertIsNone(rule.evaluate({
            "unit": "app.service",
            "priority": 4,
            "timestamp_us": 1_000,
            "message": "warning only",
        }))
        self.assertIsNone(rule.evaluate({
            "unit": "app.service",
            "priority": None,
            "timestamp_us": 1_000,
            "message": "no priority",
        }))

        templated = rule.evaluate({
            "id": 5,
            "unit": "systemd-coredump@12-3456-789.service",
            "priority": 2,
            "timestamp_us": 2_000,
            "message": "",
        })
        self.assertIsNotNone(templated)
        assert templated is not None
        self.assertEqual(templated.unit, "systemd-coredump@.service")
        self.assertEqual(templated.title, "Error in systemd-coredump@.service")
        self.assertEqual(templated.summary, "(empty message)")

        plain = rule.evaluate({
            "comm": "dbus-daemon",
            "source": "journald.system",
            "priority": 3,
            "timestamp_us": 3_000,
            "message": "Connection refused",
        })
        self.assertIsNotNone(plain)
        assert plain is not None
        self.assertEqual(plain.unit, "dbus-daemon")

    def test_default_rules_order_specific_before_general(self):
        rules = default_rules()
        self.assertEqual(
            [r.rule_id for r in rules],
            [
                "kernel.hardware",
                "systemd.crash_loop",
                "security.auth_failure",
                "journal.high_severity",
            ],
        )

    def test_dotted_template_unit_normalization_and_crash_loop_pruning(self):
        from helix.diagnostics.rules import normalize_unit

        self.assertEqual(normalize_unit("ssh@10.0.0.1.service"), "ssh@.service")
        self.assertEqual(normalize_unit("user@1000.service"), "user@.service")

        rule = ServiceCrashLoopRule(threshold=3, window_seconds=60)
        base = 1_000_000_000
        # Distinct template instances aggregate into one crash loop.
        self.assertIsNone(rule.evaluate({
            "unit": "worker@1.service",
            "timestamp_us": base + 5_000_000,
            "message": "Failed with result 'exit-code'.",
        }))
        # Out-of-order earlier timestamp still counts inside window.
        self.assertIsNone(rule.evaluate({
            "unit": "worker@2.service",
            "timestamp_us": base,
            "message": "Failed with result 'exit-code'.",
        }))
        match = rule.evaluate({
            "unit": "worker@3.service",
            "timestamp_us": base + 10_000_000,
            "message": "Failed with result 'exit-code'.",
        })
        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.unit, "worker@.service")

        # Stale history entries are pruned once > 256 keys accumulate.
        for i in range(270):
            rule.evaluate({
                "unit": f"ephemeral-{i}.service",
                "timestamp_us": base,
                "message": "Failed with result 'exit-code'.",
            })
        rule.evaluate({
            "unit": "fresh.service",
            "timestamp_us": base + 120_000_000,
            "message": "Failed with result 'exit-code'.",
        })
        self.assertEqual(len(rule._history), 1)
        self.assertIn("fresh.service", rule._history)


class DiagnosticsWorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp_dir.name) / "diag.db")
        self.store = AlertStore(self.db)

    def tearDown(self):
        self.db.close()
        self.temp_dir.cleanup()

    def test_engine_short_circuits_deduplicates_and_isolates_callback_error(self):
        calls = []

        def flaky_callback(alert_id, match):
            calls.append((alert_id, match.rule_id))
            raise RuntimeError("boom")

        engine = DiagnosticsEngine(
            alert_store=self.store,
            on_new_alert=flaky_callback,
        )
        event = {
            "unit": "kernel",
            "priority": 2,
            "timestamp_us": 1_000,
            "message": "Out of memory: Killed process 1",
        }
        # First match hits kernel.hardware (not journal.high_severity) and fires callback.
        self.assertEqual(engine.process_event(event), 1)
        # Duplicate match updates existing alert and does NOT invoke callback again.
        self.assertEqual(engine.process_event(event), 1)
        self.assertEqual(calls, [(1, "kernel.hardware")])

        # Ignored units (including templated instances) produce no alerts.
        quiet_engine = DiagnosticsEngine(
            alert_store=self.store,
            ignored_units={"user@.service"},
        )
        self.assertIsNone(quiet_engine.process_event({
            "unit": "user@1000.service",
            "priority": 2,
            "timestamp_us": 2_000,
            "message": "noisy failure",
        }))

    def test_worker_processes_events_checkpoints_and_fires_callback(self):
        self.db.store_events([
            SystemEvent(
                source="journald.system",
                event_type="journal.entry",
                timestamp_us=1_000,
                message="Normal startup log",
                priority=6,
                unit="systemd",
                journal_cursor="c-1",
            ),
            SystemEvent(
                source="journald.system",
                event_type="journal.entry",
                timestamp_us=2_000,
                message="Out of memory: Killed process 42",
                priority=2,
                unit="kernel",
                journal_cursor="c-2",
            ),
        ])

        received = []
        engine = DiagnosticsEngine(
            alert_store=self.store,
            on_new_alert=lambda alert_id, match: received.append((alert_id, match.rule_id)),
        )
        worker = DiagnosticsWorker(
            database=self.db,
            engine=engine,
            start_from_latest=False,
        )

        self.assertEqual(worker.process_once(), 2)
        # Second call sees no new events because checkpoint advanced.
        self.assertEqual(worker.process_once(), 0)

        self.assertEqual(received, [(1, "kernel.hardware")])
        alerts = self.store.list_alerts(status="open")
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "kernel.hardware")

    def test_start_from_latest_persists_min_timestamp_across_restart(self):
        startup_us = time.time_ns() // 1000
        # Existing row before daemon first start.
        self.db.store_event(
            SystemEvent(
                source="journald.system",
                event_type="journal.entry",
                timestamp_us=startup_us - 60_000_000,
                message="Out of memory: pre-existing",
                priority=2,
                unit="kernel",
                journal_cursor="c-old-0",
            )
        )

        worker1 = DiagnosticsWorker(
            database=self.db,
            start_from_latest=True,
        )
        self.assertEqual(worker1.process_once(), 0)
        self.assertEqual(
            self.db.get_last_cursor(DIAGNOSTICS_CHECKPOINT_NAME),
            "1",
        )
        self.assertIsNotNone(
            self.db.get_last_cursor(DIAGNOSTICS_MIN_TIMESTAMP_KEY)
        )

        # Simulate daemon restart while historical backfill inserts older events.
        self.db.store_event(
            SystemEvent(
                source="journald.system",
                event_type="journal.entry",
                timestamp_us=startup_us - 10_000_000,
                message="Out of memory: backfill row",
                priority=2,
                unit="kernel",
                journal_cursor="c-backfill",
            )
        )
        worker2 = DiagnosticsWorker(
            database=self.db,
            start_from_latest=True,
        )
        self.assertEqual(worker2.process_once(), 1)
        self.assertEqual(self.store.list_alerts(), [])

        # Live event at/after startup triggers an alert.
        self.db.store_event(
            SystemEvent(
                source="journald.system",
                event_type="journal.entry",
                timestamp_us=time.time_ns() // 1000 + 1_000_000,
                message="Out of memory: live row",
                priority=2,
                unit="kernel",
                journal_cursor="c-live",
            )
        )
        self.assertEqual(worker2.process_once(), 1)
        alerts = self.store.list_alerts(status="open")
        self.assertEqual(len(alerts), 1)
        self.assertIn("live row", alerts[0]["summary"])

    def test_worker_validation_and_lifecycle(self):
        with self.assertRaises(ValueError):
            DiagnosticsWorker(self.db, poll_interval=0)
        with self.assertRaises(ValueError):
            DiagnosticsWorker(self.db, batch_size=0)

        worker = DiagnosticsWorker(self.db, poll_interval=60.0)
        with self.assertRaises(ValueError):
            worker.stop(timeout=-1)

        worker.start()
        with self.assertRaises(RuntimeError):
            worker.start()
        self.assertTrue(worker.stop(timeout=2.0))
        with self.assertRaises(RuntimeError):
            worker.start()

    def test_worker_drains_full_batches_without_sleeping(self):
        worker = DiagnosticsWorker(self.db, poll_interval=60.0, batch_size=2)
        with patch.object(
            worker,
            "process_once",
            side_effect=[2, 0],
        ) as mock_process:
            def stop_on_wait(_timeout):
                return True

            with patch.object(worker._stop_event, "wait", side_effect=stop_on_wait):
                worker._run()
        self.assertEqual(mock_process.call_count, 2)

    def test_start_and_stop_interrupts_poll_wait(self):
        worker = DiagnosticsWorker(self.db, poll_interval=60.0)
        worker.start()
        self.assertTrue(worker.stop(timeout=2.0))


if __name__ == "__main__":
    unittest.main()