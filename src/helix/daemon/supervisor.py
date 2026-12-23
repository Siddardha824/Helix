
from __future__ import annotations

import logging
from pathlib import Path
from threading import Event
from typing import Callable

from helix.daemon.collector_manager import CollectorManager
from helix.daemon.signals import SignalHandler
from helix.daemon.retention import RetentionWorker
from helix.storage.database import Database
from helix.diagnostics.engine import DiagnosticsWorker


DatabaseFactory = Callable[[str | Path], Database]


class DaemonSupervisor:
    """
    Coordinate the lifecycle of the Helix daemon.

    The supervisor owns the database, signal handler, and collector
    manager. Collectors must stop before the database is closed.
    """

    def __init__(
        self,
        database_path: str | Path,
        database_factory: DatabaseFactory = Database,
        collector_manager_factory: Callable[..., CollectorManager] = (
            CollectorManager
        ),
        logger: logging.Logger | None = None,
        shutdown_timeout: float | None = 30.0,
        retention_days: int | None = 30,
        enable_diagnostics: bool = True,
    ) -> None:
        if shutdown_timeout is not None and shutdown_timeout < 0:
            raise ValueError(
                "shutdown_timeout cannot be negative"
            )

        self.database_path = Path(database_path)
        self.database_factory = database_factory
        self.collector_manager_factory = collector_manager_factory
        self.logger = logger or logging.getLogger(__name__)
        self.shutdown_timeout = shutdown_timeout
        self.retention_days = retention_days
        self.enable_diagnostics = enable_diagnostics

        self.stop_event = Event()

        self.database: Database | None = None
        self.collector_manager: CollectorManager | None = None
        self.retention_worker: RetentionWorker | None = None
        self.diagnostics_worker: DiagnosticsWorker | None = None
        self.signal_handler = SignalHandler(
            self.stop_event,
            logger=self.logger,
        )

        self._running = False
        self._shutdown_complete = False

    @property
    def running(self) -> bool:
        return self._running

    @property
    def shutdown_complete(self) -> bool:
        return self._shutdown_complete

    def request_shutdown(self) -> None:
        """Request graceful daemon shutdown."""
        self.stop_event.set()

    def run(self) -> None:
        """
        Run the daemon until shutdown is requested.

        This method must be called from the main thread because
        Python signal handlers can only be installed there.
        """

        if self._running:
            raise RuntimeError(
                "Daemon supervisor is already running"
            )

        if self._shutdown_complete:
            raise RuntimeError(
                "Daemon supervisor cannot be restarted"
            )

        self._running = True

        try:
            self.logger.info("Starting Helix daemon")

            self.database = self.database_factory(
                self.database_path
            )

            self.signal_handler.install()

            self.collector_manager = (
                self.collector_manager_factory(
                    database=self.database,
                )
            )

            self.collector_manager.start()

            if self.retention_days is not None:
                self.retention_worker = RetentionWorker(
                    database=self.database,
                    retention_days=self.retention_days,
                    logger=self.logger,
                )
                self.retention_worker.start()

            if self.enable_diagnostics:
                self.diagnostics_worker = DiagnosticsWorker(
                    database=self.database,
                    logger=self.logger,
                )
                self.diagnostics_worker.start()

            self.logger.info("Helix daemon started")

            self.stop_event.wait()

        except KeyboardInterrupt:
            self.logger.info(
                "Keyboard interrupt received; shutting down"
            )
            self.request_shutdown()

        except Exception:
            self.logger.exception(
                "Helix daemon encountered a fatal error"
            )
            raise

        finally:
            self._shutdown()

    def _shutdown(self) -> None:
        """Stop collectors and release daemon resources."""

        self.logger.info("Shutting down Helix daemon")

        self.request_shutdown()

        collectors_stopped = True

        if self.collector_manager is not None:
            collectors_stopped = self.collector_manager.stop(
                timeout=self.shutdown_timeout
            )

        retention_stopped = True
        if self.retention_worker is not None:
            retention_stopped = self.retention_worker.stop(
                timeout=self.shutdown_timeout
            )

        diagnostics_stopped = True
        if self.diagnostics_worker is not None:
            diagnostics_stopped = self.diagnostics_worker.stop(
                timeout=self.shutdown_timeout
            )

        if not (collectors_stopped and retention_stopped and diagnostics_stopped):
            self.logger.critical(
                "Background workers are still running. "
                "The database will remain open to avoid "
                "closing it while workers may still be using it."
            )
            self.signal_handler.restore()
            self._running = False
            return

        if self.database is not None:
            self.database.close()
            self.database = None

        self.signal_handler.restore()

        self._shutdown_complete = True
        self._running = False

        self.logger.info("Helix daemon stopped")
