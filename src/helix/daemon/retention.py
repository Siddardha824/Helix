from __future__ import annotations

import logging
import time
from threading import Event, Lock, Thread

from helix.storage.database import Database


SECONDS_PER_DAY = 86_400
MICROSECONDS_PER_SECOND = 1_000_000


class RetentionWorker:
    """Periodically prune events older than retention_days."""

    def __init__(
        self,
        database: Database,
        retention_days: int = 30,
        interval_seconds: float = 3600.0,
        logger: logging.Logger | None = None,
    ) -> None:
        if retention_days < 1:
            raise ValueError("retention_days must be at least 1")
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")

        self.database = database
        self.retention_days = retention_days
        self.interval_seconds = interval_seconds
        self.logger = logger or logging.getLogger(__name__)

        self._stop_event = Event()
        self._lock = Lock()
        self._thread: Thread | None = None

    def prune_once(self, now_us: int | None = None) -> int:
        """Delete expired events once, reclaim space, and return count."""
        current_us = (
            time.time_ns() // 1000 if now_us is None else now_us
        )
        cutoff_us = max(
            0,
            current_us
            - (
                self.retention_days
                * SECONDS_PER_DAY
                * MICROSECONDS_PER_SECOND
            ),
        )

        deleted = self.database.prune_events_before(cutoff_us)

        if deleted > 0:
            self.database.incremental_vacuum(pages=2000)
            self.logger.info(
                "Pruned %d events older than %d days",
                deleted,
                self.retention_days,
            )

        return deleted

    def start(self) -> None:
        with self._lock:
            if self._thread is not None:
                raise RuntimeError("RetentionWorker already started")
            if self._stop_event.is_set():
                raise RuntimeError("RetentionWorker cannot start after shutdown")

            self._thread = Thread(
                target=self._run,
                name="helix-retention",
                daemon=False,
            )
            self._thread.start()

    def _run(self) -> None:
        self.logger.info(
            "Retention worker started (retention=%d days, interval=%.0fs)",
            self.retention_days,
            self.interval_seconds,
        )

        while not self._stop_event.is_set():
            try:
                self.prune_once()
            except Exception:
                self.logger.exception("Retention pruning failed")

            if self._stop_event.wait(self.interval_seconds):
                break

        self.logger.info("Retention worker stopped")

    def stop(self, timeout: float | None = None) -> bool:
        if timeout is not None and timeout < 0:
            raise ValueError("timeout cannot be negative")

        self._stop_event.set()

        with self._lock:
            thread = self._thread

        if thread is None:
            return True

        thread.join(timeout=timeout)
        return not thread.is_alive()