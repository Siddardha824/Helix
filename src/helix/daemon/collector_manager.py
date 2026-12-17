
from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from threading import Event, Lock, Thread
from time import monotonic
from typing import Protocol

from helix.collectors.journald import JournalCollector
from helix.storage.database import Database


class Collector(Protocol):
    """Interface required by a collector managed by CollectorManager."""

    def run_forever(
        self,
        stop_event: Event | None = None,
    ) -> None:
        ...


CollectorFactory = Callable[[Database, str], Collector]


class CollectorManager:
    """
    Manage independent journal collector workers.

    Each configured scope runs in its own thread. If a collector raises
    an exception or exits unexpectedly, its worker creates a new collector
    and retries with exponential backoff.

    All collectors share the same Database instance.
    """

    DEFAULT_SCOPES = ("system", "user")

    def __init__(
        self,
        database: Database,
        scopes: Sequence[str] = DEFAULT_SCOPES,
        collector_factory: CollectorFactory | None = None,
        initial_backoff: float = 1.0,
        max_backoff: float = 60.0,
        logger: logging.Logger | None = None,
    ) -> None:
        if not scopes:
            raise ValueError("At least one collector scope is required")

        if len(set(scopes)) != len(scopes):
            raise ValueError("Collector scopes must be unique")

        invalid_scopes = set(scopes) - {"system", "user"}
        if invalid_scopes:
            raise ValueError(
                f"Unsupported collector scopes: {sorted(invalid_scopes)}"
            )

        if initial_backoff <= 0:
            raise ValueError("initial_backoff must be greater than zero")

        if max_backoff < initial_backoff:
            raise ValueError(
                "max_backoff must be greater than or equal to initial_backoff"
            )

        self.database = database
        self.scopes = tuple(scopes)
        self.initial_backoff = initial_backoff
        self.max_backoff = max_backoff
        self.logger = logger or logging.getLogger(__name__)

        self.collector_factory = (
            collector_factory or self._default_collector_factory
        )

        self._stop_event = Event()
        self._threads: dict[str, Thread] = {}
        self._lock = Lock()
        self._started = False

    @staticmethod
    def _default_collector_factory(
        database: Database,
        scope: str,
    ) -> JournalCollector:
        """Create the standard journald collector for a scope."""
        return JournalCollector(
            database=database,
            scope=scope,
        )

    @property
    def started(self) -> bool:
        """Whether the manager has been started."""
        with self._lock:
            return self._started

    @property
    def is_running(self) -> bool:
        """Whether at least one collector worker is alive."""
        with self._lock:
            threads = tuple(self._threads.values())

        return any(thread.is_alive() for thread in threads)

    def start(self) -> None:
        """
        Start one worker thread for each configured collector scope.

        A manager instance can only be started once.
        """

        with self._lock:
            if self._started:
                raise RuntimeError(
                    "CollectorManager has already been started"
                )

            if self._stop_event.is_set():
                raise RuntimeError(
                    "CollectorManager cannot start after shutdown"
                )

            self._started = True

            try:
                for scope in self.scopes:
                    thread = Thread(
                        target=self._worker_main,
                        args=(scope,),
                        name=f"helix-collector-{scope}",
                        daemon=False,
                    )

                    self._threads[scope] = thread
                    thread.start()

            except Exception:
                self._stop_event.set()
                raise

        self.logger.info(
            "Collector manager started for scopes: %s",
            ", ".join(self.scopes),
        )

    def _worker_main(self, scope: str) -> None:
        """
        Run and supervise a single collector scope.

        Collector failures are isolated to this worker. They do not
        terminate the other collector workers.
        """

        backoff = self.initial_backoff

        while not self._stop_event.is_set():
            try:
                self.logger.info(
                    "Starting journald collector for scope '%s'",
                    scope,
                )

                collector = self.collector_factory(
                    self.database,
                    scope,
                )

                if self._stop_event.is_set():
                    break

                collector.run_forever(
                    stop_event=self._stop_event,
                )

                if self._stop_event.is_set():
                    break

                self.logger.warning(
                    "Collector for scope '%s' exited unexpectedly",
                    scope,
                )

            except Exception:
                self.logger.exception(
                    "Collector for scope '%s' failed",
                    scope,
                )

            if self._stop_event.is_set():
                break

            self.logger.warning(
                "Restarting collector for scope '%s' in %.2f seconds",
                scope,
                backoff,
            )

            # Event.wait() makes the backoff interruptible by shutdown.
            if self._stop_event.wait(backoff):
                break

            backoff = min(
                backoff * 2,
                self.max_backoff,
            )

        self.logger.info(
            "Collector worker for scope '%s' stopped",
            scope,
        )

    def stop(self, timeout: float | None = None) -> bool:
        """
        Request shutdown and wait for all workers to finish.

        Args:
            timeout: Maximum total time to wait, in seconds.
                     None means wait indefinitely.

        Returns:
            True if every worker stopped, otherwise False.
        """

        if timeout is not None and timeout < 0:
            raise ValueError("timeout cannot be negative")

        self._stop_event.set()

        with self._lock:
            threads = tuple(self._threads.values())

        deadline = (
            None if timeout is None else monotonic() + timeout
        )

        for thread in threads:
            if deadline is None:
                thread.join()
            else:
                remaining = max(0.0, deadline - monotonic())
                thread.join(timeout=remaining)

        stopped = not any(
            thread.is_alive()
            for thread in threads
        )

        if stopped:
            self.logger.info("All collector workers stopped")
        else:
            alive = [
                thread.name
                for thread in threads
                if thread.is_alive()
            ]

            self.logger.warning(
                "Collector workers did not stop before timeout: %s",
                ", ".join(alive),
            )

        return stopped
