import tempfile
import unittest
from pathlib import Path

from helix.core.events import SystemEvent
from helix.diagnostics.engine import DiagnosticsEngine, DiagnosticsWorker
from helix.diagnostics.rules import (
    AuthFailureRule,
    KernelHardwareRule,
    ServiceCrashLoopRule,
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


class DiagnosticsWorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp_dir.name) / "diag.db")
        self.store = AlertStore(self.db)

    def tearDown(self):
        self.db.close()
        self.temp_dir.cleanup()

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

    def test_start_and_stop_interrupts_poll_wait(self):
        worker = DiagnosticsWorker(self.db, poll_interval=60.0)
        worker.start()
        self.assertTrue(worker.stop(timeout=2.0))


if __name__ == "__main__":
    unittest.main()