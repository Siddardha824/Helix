import subprocess
import unittest

from helix.ipc.notifier import DesktopNotifier, severity_to_urgency
from helix.storage.alerts import AlertMatch


class FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class DesktopNotifierTests(unittest.TestCase):

    @staticmethod
    def _make_match(
        severity: int = 2,
        rule_id: str = "kernel.hardware",
        unit: str | None = "kernel",
    ) -> AlertMatch:
        return AlertMatch(
            rule_id=rule_id,
            severity=severity,
            title="Out of Memory (OOM Killer)",
            summary="Killed process 42 (python)",
            timestamp_us=1_000_000,
            unit=unit,
        )

    def test_severity_to_urgency_mapping(self):
        self.assertEqual(severity_to_urgency(0), "critical")
        self.assertEqual(severity_to_urgency(2), "critical")
        self.assertEqual(severity_to_urgency(3), "normal")
        self.assertEqual(severity_to_urgency(4), "normal")
        self.assertEqual(severity_to_urgency(6), "low")

    def test_dispatches_command_with_expected_arguments(self):
        commands: list[list[str]] = []

        def fake_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
            commands.append(cmd)
            return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

        notifier = DesktopNotifier(
            enabled=True,
            min_severity=3,
            cooldown_seconds=60.0,
            notify_binary="/usr/bin/notify-send",
            runner=fake_runner,
            clock=FakeClock(),
        )

        sent = notifier.notify_alert(7, self._make_match(severity=2))

        self.assertTrue(sent)
        self.assertEqual(len(commands), 1)
        cmd = commands[0]
        self.assertEqual(cmd[0], "/usr/bin/notify-send")
        self.assertIn("critical", cmd)
        self.assertIn("Helix Alert #7: Out of Memory (OOM Killer)", cmd)
        self.assertIn("[kernel] Killed process 42 (python)", cmd)

    def test_suppresses_low_severity_and_disabled_notifier(self):
        called = False

        def fake_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
            nonlocal called
            called = True
            return subprocess.CompletedProcess(cmd, returncode=0)

        notifier = DesktopNotifier(
            enabled=True,
            min_severity=2,
            notify_binary="/usr/bin/notify-send",
            runner=fake_runner,
        )
        self.assertFalse(notifier.notify_alert(1, self._make_match(severity=3)))

        disabled = DesktopNotifier(
            enabled=False,
            notify_binary="/usr/bin/notify-send",
            runner=fake_runner,
        )
        self.assertFalse(disabled.notify_alert(2, self._make_match(severity=1)))
        self.assertFalse(called)

    def test_cooldown_rate_limits_same_rule_and_unit(self):
        clock = FakeClock(100.0)
        count = 0

        def fake_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
            nonlocal count
            count += 1
            return subprocess.CompletedProcess(cmd, returncode=0)

        notifier = DesktopNotifier(
            cooldown_seconds=30.0,
            notify_binary="/usr/bin/notify-send",
            runner=fake_runner,
            clock=clock,
        )

        match = self._make_match()
        self.assertTrue(notifier.notify_alert(1, match))
        # Suppressed within cooldown window.
        clock.advance(10.0)
        self.assertFalse(notifier.notify_alert(2, match))
        # Different unit is allowed immediately.
        self.assertTrue(
            notifier.notify_alert(3, self._make_match(unit="nginx.service"))
        )
        # Original key allowed again after cooldown expires.
        clock.advance(25.0)
        self.assertTrue(notifier.notify_alert(4, match))
        self.assertEqual(count, 3)

    def test_handles_missing_binary_and_nonzero_exit(self):
        missing = DesktopNotifier(notify_binary="")
        self.assertFalse(missing.notify_alert(1, self._make_match()))

        failing = DesktopNotifier(
            notify_binary="/usr/bin/notify-send",
            runner=lambda cmd: subprocess.CompletedProcess(
                cmd, returncode=1, stdout="", stderr="dbus unavailable"
            ),
        )
        self.assertFalse(failing.notify_alert(1, self._make_match()))

    def test_validation_runner_exception_and_unit_none_body(self):
        with self.assertRaises(ValueError):
            DesktopNotifier(min_severity=8)
        with self.assertRaises(ValueError):
            DesktopNotifier(cooldown_seconds=-1)

        def exploding_runner(_cmd):
            raise OSError("exec failed")

        exploding = DesktopNotifier(
            notify_binary="/usr/bin/notify-send",
            runner=exploding_runner,
        )
        self.assertFalse(exploding.notify_alert(1, self._make_match()))

        seen: list[list[str]] = []
        no_unit = DesktopNotifier(
            notify_binary="/usr/bin/notify-send",
            runner=lambda cmd: (seen.append(cmd) or None),
        )
        self.assertTrue(no_unit.notify_alert(5, self._make_match(unit=None)))
        self.assertEqual(seen[0][-1], "Killed process 42 (python)")
        self.assertIn("--", seen[0])
        self.assertEqual(seen[0].index("--") + 2, len(seen[0]) - 1)

    def test_cooldown_rejects_nonfinite_and_rolls_back_on_failure(self):
        with self.assertRaises(ValueError):
            DesktopNotifier(cooldown_seconds=float("nan"))
        with self.assertRaises(ValueError):
            DesktopNotifier(cooldown_seconds=float("inf"))

        clock = FakeClock(100.0)
        attempts = 0

        def fail_once_then_succeed(cmd: list[str]) -> subprocess.CompletedProcess[str]:
            nonlocal attempts
            attempts += 1
            code = 1 if attempts == 1 else 0
            return subprocess.CompletedProcess(cmd, returncode=code, stdout="", stderr="err")

        notifier = DesktopNotifier(
            cooldown_seconds=60.0,
            notify_binary="/usr/bin/notify-send",
            runner=fail_once_then_succeed,
            clock=clock,
        )
        match = self._make_match()
        self.assertFalse(notifier.notify_alert(1, match))
        # Failure rolled back cooldown so immediate retry succeeds.
        self.assertTrue(notifier.notify_alert(1, match))
        self.assertEqual(attempts, 2)


if __name__ == "__main__":
    unittest.main()
