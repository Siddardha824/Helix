from __future__ import annotations

import re
from collections import defaultdict, deque
from typing import Any, Mapping, Protocol

from helix.storage.alerts import AlertMatch


MICROSECONDS_PER_SECOND = 1_000_000


class DiagnosticRule(Protocol):
    """Interface for a rule that evaluates normalized event dicts."""

    rule_id: str

    def evaluate(self, event: Mapping[str, Any]) -> AlertMatch | None:
        ...


class KernelHardwareRule:
    """Detect critical kernel/hardware errors (OOM, I/O errors, GPU hangs, thermal)."""

    rule_id = "kernel.hardware"

    _PATTERNS: tuple[tuple[re.Pattern[str], int, str], ...] = (
        (
            re.compile(r"out of memory|oom-killer|killed process", re.IGNORECASE),
            2,
            "Out of Memory (OOM Killer)",
        ),
        (
            re.compile(r"\b(i/o error|blk_update_request|ext4-fs error|btrfs error)\b", re.IGNORECASE),
            2,
            "Disk / Filesystem I/O Error",
        ),
        (
            re.compile(r"kernel panic|general protection fault|segfault at", re.IGNORECASE),
            1,
            "Kernel Fault / Crash",
        ),
        (
            re.compile(r"cpu\d+.*temperature above threshold|thermal throttling", re.IGNORECASE),
            3,
            "Thermal Throttling Detected",
        ),
        (
            re.compile(r"gpu hang|drm:.*reset|amdgpu:.*reset|nvrm:.*xid", re.IGNORECASE),
            2,
            "GPU Hang or Driver Reset",
        ),
    )

    def evaluate(self, event: Mapping[str, Any]) -> AlertMatch | None:
        message = event.get("message") or ""
        unit = event.get("unit")
        comm = event.get("comm")

        priority = event.get("priority")
        is_kernel = (
            unit == "kernel"
            or comm == "kernel"
            or event.get("pid") == 0
        )
        if not is_kernel and (priority is None or priority > 3):
            return None

        for pattern, severity, title in self._PATTERNS:
            if pattern.search(message):
                effective_severity = (
                    min(severity, priority) if priority is not None else severity
                )
                return AlertMatch(
                    rule_id=self.rule_id,
                    severity=effective_severity,
                    title=title,
                    summary=message[:300],
                    timestamp_us=event["timestamp_us"],
                    unit=unit or "kernel",
                    sample_event_id=event.get("id"),
                )

        return None


class ServiceCrashLoopRule:
    """Detect a systemd unit failing or restarting repeatedly within a window."""

    rule_id = "systemd.crash_loop"

    _FAILURE_PATTERN = re.compile(
        r"failed with result|entered failed state|scheduled restart job|main process exited.*status=[^0]",
        re.IGNORECASE,
    )

    def __init__(
        self,
        threshold: int = 3,
        window_seconds: int = 300,
    ) -> None:
        if threshold < 2:
            raise ValueError("threshold must be at least 2")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")

        self.threshold = threshold
        self.window_us = window_seconds * MICROSECONDS_PER_SECOND
        self._history: dict[str, deque[int]] = defaultdict(deque)

    def evaluate(self, event: Mapping[str, Any]) -> AlertMatch | None:
        unit = event.get("unit")
        message = event.get("message") or ""

        if not unit or not self._FAILURE_PATTERN.search(message):
            return None

        ts = event["timestamp_us"]
        window = self._history[unit]
        window.append(ts)

        cutoff = ts - self.window_us
        while window and window[0] < cutoff:
            window.popleft()

        if len(window) >= self.threshold:
            return AlertMatch(
                rule_id=self.rule_id,
                severity=2,
                title=f"Service crash loop: {unit}",
                summary=(
                    f"{unit} failed/restarted {len(window)} times "
                    f"within {self.window_us // MICROSECONDS_PER_SECOND}s. "
                    f"Latest: {message[:200]}"
                ),
                timestamp_us=ts,
                unit=unit,
                sample_event_id=event.get("id"),
            )

        return None


class AuthFailureRule:
    """Detect repeated authentication failures (sudo, sshd, PAM, polkit)."""

    rule_id = "security.auth_failure"

    _AUTH_PATTERN = re.compile(
        r"authentication failure|failed password|incorrect password attempts|invalid user",
        re.IGNORECASE,
    )

    def __init__(
        self,
        threshold: int = 5,
        window_seconds: int = 300,
    ) -> None:
        if threshold < 2:
            raise ValueError("threshold must be at least 2")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")

        self.threshold = threshold
        self.window_us = window_seconds * MICROSECONDS_PER_SECOND
        self._history: dict[str, deque[int]] = defaultdict(deque)

    def evaluate(self, event: Mapping[str, Any]) -> AlertMatch | None:
        message = event.get("message") or ""
        if not self._AUTH_PATTERN.search(message):
            return None

        source_key = event.get("unit") or event.get("comm") or "auth"
        ts = event["timestamp_us"]
        window = self._history[source_key]
        window.append(ts)

        cutoff = ts - self.window_us
        while window and window[0] < cutoff:
            window.popleft()

        if len(window) >= self.threshold:
            return AlertMatch(
                rule_id=self.rule_id,
                severity=3,
                title=f"Repeated authentication failures ({source_key})",
                summary=(
                    f"{len(window)} failed auth attempts in "
                    f"{self.window_us // MICROSECONDS_PER_SECOND}s. "
                    f"Latest: {message[:200]}"
                ),
                timestamp_us=ts,
                unit=source_key,
                sample_event_id=event.get("id"),
            )

        return None


class HighSeverityRule:
    """Fallback rule for high-severity logs (Emergency, Alert, Critical, Error)."""

    rule_id = "journal.high_severity"

    def __init__(self, max_priority: int = 3) -> None:
        if not 0 <= max_priority <= 7:
            raise ValueError("max_priority must be between 0 and 7")
        self.max_priority = max_priority

    _TEMPLATE_UNIT_RE = re.compile(r"^([^@]+@)[^.]*(\.[a-z]+)$")
    
    def _normalize_unit(self, unit: str | None) -> str | None:
        """Collapse systemd template instance IDs (e.g., foo@1234.service -> foo@.service)."""
        if not unit:
            return unit
        return self._TEMPLATE_UNIT_RE.sub(r"\1\2", unit)

    def evaluate(self, event: Mapping[str, Any]) -> AlertMatch | None:
        priority = event.get("priority")
        if priority is None or priority > self.max_priority:
            return None

        raw_unit = event.get("unit") or event.get("comm") or event.get("source")
        unit = self._normalize_unit(raw_unit)

        message = event.get("message") or "(empty message)"

        return AlertMatch(
            rule_id=self.rule_id,
            severity=priority,
            title=f"Error in {unit}",
            summary=message[:300],
            timestamp_us=event["timestamp_us"],
            unit=unit,
            sample_event_id=event.get("id"),
        )


def default_rules() -> list[DiagnosticRule]:
    """Return the standard rule pipeline ordered from specific to general."""
    return [
        KernelHardwareRule(),
        ServiceCrashLoopRule(),
        AuthFailureRule(),
        HighSeverityRule(max_priority=3),
    ]