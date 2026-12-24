from __future__ import annotations

import logging
import math
import shutil
import subprocess
from collections.abc import Callable
from threading import Lock
from time import monotonic

from helix.storage.alerts import AlertMatch


CommandRunner = Callable[[list[str]], subprocess.CompletedProcess[str] | None]


def severity_to_urgency(severity: int) -> str:
    """Map syslog severity (0..7) to freedesktop notification urgency."""
    if severity <= 2:
        return "critical"
    if severity <= 4:
        return "normal"
    return "low"


class DesktopNotifier:
    """Send native Linux desktop notifications for Helix alerts."""

    def __init__(
        self,
        enabled: bool = True,
        min_severity: int = 3,
        cooldown_seconds: float = 60.0,
        app_name: str = "Helix Daemon",
        notify_binary: str | None = None,
        runner: CommandRunner | None = None,
        clock: Callable[[], float] = monotonic,
        logger: logging.Logger | None = None,
    ) -> None:
        if not 0 <= min_severity <= 7:
            raise ValueError("min_severity must be between 0 and 7")
        if not math.isfinite(cooldown_seconds) or cooldown_seconds < 0:
            raise ValueError("cooldown_seconds must be finite and non-negative")

        self.enabled = enabled
        self.min_severity = min_severity
        self.cooldown_seconds = cooldown_seconds
        self.app_name = app_name
        self.notify_binary = (
            notify_binary
            if notify_binary is not None
            else shutil.which("notify-send")
        )
        self.runner = runner or self._default_runner
        self.clock = clock
        self.logger = logger or logging.getLogger(__name__)

        self._lock = Lock()
        self._last_notified: dict[tuple[str, str | None], float] = {}

    @staticmethod
    def _default_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            cmd,
            check=False,
            capture_output=True,
            text=True,
            timeout=5.0,
        )

    def notify_alert(self, alert_id: int, match: AlertMatch) -> bool:
        """
        Send a desktop notification for an alert if eligible.

        Returns True if a notification was dispatched, False if suppressed/failed.
        """
        if not self.enabled:
            return False

        if match.severity > self.min_severity:
            return False

        if not self.notify_binary:
            self.logger.debug("notify-send not found; skipping desktop notification")
            return False

        key = (match.rule_id, match.unit)
        now = self.clock()

        with self._lock:
            if len(self._last_notified) > 512:
                cutoff = now - self.cooldown_seconds
                self._last_notified = {
                    k: ts for k, ts in self._last_notified.items() if ts > cutoff
                }
            last = self._last_notified.get(key)
            if last is not None and (now - last) < self.cooldown_seconds:
                return False
            self._last_notified[key] = now

        urgency = severity_to_urgency(match.severity)
        body = match.summary
        if match.unit:
            body = f"[{match.unit}] {body}"

        cmd = [
            self.notify_binary,
            "--app-name",
            self.app_name,
            "--urgency",
            urgency,
            "--",
            f"Helix Alert #{alert_id}: {match.title}",
            body,
        ]

        try:
            result = self.runner(cmd)
            if result is not None and result.returncode != 0:
                self.logger.warning(
                    "notify-send exited with code %d: %s",
                    result.returncode,
                    (result.stderr or "").strip(),
                )
                with self._lock:
                    if self._last_notified.get(key) == now:
                        self._last_notified.pop(key, None)
                return False
            return True
        except Exception:
            self.logger.exception("Failed to dispatch desktop notification")
            with self._lock:
                if self._last_notified.get(key) == now:
                    self._last_notified.pop(key, None)
            return False