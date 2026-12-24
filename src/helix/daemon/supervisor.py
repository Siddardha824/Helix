from __future__ import annotations

import logging
from pathlib import Path
from threading import Event
from typing import Any, Callable

from helix.daemon.collector_manager import CollectorManager
from helix.daemon.retention import RetentionWorker
from helix.daemon.signals import SignalHandler
from helix.diagnostics.engine import DiagnosticsEngine, DiagnosticsWorker
from helix.ipc.notifier import DesktopNotifier
from helix.ipc.protocol import get_socket_path
from helix.ipc.server import IPCServer
from helix.storage.alerts import AlertMatch, AlertStore
from helix.storage.database import Database
from helix.storage.queries import EventQueryService


DatabaseFactory = Callable[[str | Path], Database]


class DaemonSupervisor:
    """
    Coordinate the lifecycle of the Helix daemon.

    The supervisor owns the database, signal handler, collector manager,
    retention worker, diagnostics worker, IPC server, and desktop notifier.
    All workers and the IPC server must stop before the database is closed.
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
        ignored_units: tuple[str, ...] | list[str] = (),
        socket_path: str | Path | None = None,
        enable_ipc: bool = True,
        enable_daemon_notifications: bool = True,
        daemon_notification_min_severity: int = 3,
        daemon_notification_cooldown: float = 60.0,
        notifier: DesktopNotifier | None = None,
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
        self.ignored_units = tuple(ignored_units)
        self.socket_path = (
            Path(socket_path) if socket_path is not None else None
        )
        self.enable_ipc = enable_ipc
        self.enable_daemon_notifications = enable_daemon_notifications
        self.daemon_notification_min_severity = (
            daemon_notification_min_severity
        )
        self.daemon_notification_cooldown = daemon_notification_cooldown


        self.stop_event = Event()

        self.database: Database | None = None
        self.collector_manager: CollectorManager | None = None
        self.retention_worker: RetentionWorker | None = None
        self.diagnostics_worker: DiagnosticsWorker | None = None
        self.ipc_server: IPCServer | None = None
        self.notifier: DesktopNotifier | None = notifier
        self.signal_handler = SignalHandler(
            self.stop_event,
            logger=self.logger,
        )

        self._running = False
        self._shutdown_complete = False
        self._shutdown_failed = False

    @property
    def running(self) -> bool:
        return self._running

    @property
    def shutdown_complete(self) -> bool:
        return self._shutdown_complete

    def request_shutdown(self) -> None:
        """Request graceful daemon shutdown."""
        self.stop_event.set()

    def _get_daemon_status(self) -> dict[str, Any]:
        """Return runtime status of supervised daemon components."""
        return {
            "running": self._running,
            "collectors_running": (
                self.collector_manager.is_running
                if self.collector_manager is not None
                else False
            ),
            "retention_enabled": self.retention_worker is not None,
            "diagnostics_enabled": self.diagnostics_worker is not None,
            "daemon_notifications_enabled": bool(
                self.notifier is not None and self.notifier.enabled
            ),
        }

    def _handle_new_alert(self, alert_id: int, match: AlertMatch) -> None:
        """Fan out newly created alerts to IPC subscribers and desktop notifications."""
        if self.ipc_server is not None:
            try:
                self.ipc_server.broadcast_alert(alert_id, match)
            except Exception:
                self.logger.exception(
                    "Failed to broadcast alert #%d over IPC",
                    alert_id,
                )

        if self.notifier is not None:
            try:
                self.notifier.notify_alert(alert_id, match)
            except Exception:
                self.logger.exception(
                    "Failed to send desktop notification for alert #%d",
                    alert_id,
                )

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

        if self._shutdown_complete or self._shutdown_failed:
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

            alert_store = AlertStore(self.database)

            if self.enable_daemon_notifications and self.notifier is None:
                self.notifier = DesktopNotifier(
                    enabled=True,
                    min_severity=self.daemon_notification_min_severity,
                    cooldown_seconds=self.daemon_notification_cooldown,
                    logger=self.logger,
                )

            if self.enable_ipc:
                resolved_socket = (
                    self.socket_path
                    if self.socket_path is not None
                    else get_socket_path()
                )
                self.ipc_server = IPCServer(
                    socket_path=resolved_socket,
                    alert_store=alert_store,
                    query_service=EventQueryService(self.database),
                    status_provider=self._get_daemon_status,
                    logger=self.logger,
                )
                self.ipc_server.start()

            if self.enable_diagnostics:
                engine = DiagnosticsEngine(
                    alert_store=alert_store,
                    on_new_alert=self._handle_new_alert,
                    ignored_units=self.ignored_units,
                    logger=self.logger,
                )
                self.diagnostics_worker = DiagnosticsWorker(
                    database=self.database,
                    engine=engine,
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
        """Stop all workers and IPC server, then release daemon resources."""

        self.logger.info("Shutting down Helix daemon")

        self.request_shutdown()

        collectors_stopped = True
        if self.collector_manager is not None:
            collectors_stopped = self.collector_manager.stop(
                timeout=self.shutdown_timeout
            )

        diagnostics_stopped = True
        if self.diagnostics_worker is not None:
            diagnostics_stopped = self.diagnostics_worker.stop(
                timeout=self.shutdown_timeout
            )

        retention_stopped = True
        if self.retention_worker is not None:
            retention_stopped = self.retention_worker.stop(
                timeout=self.shutdown_timeout
            )

        ipc_stopped = True
        if self.ipc_server is not None:
            ipc_stopped = self.ipc_server.stop(
                timeout=self.shutdown_timeout
            )

        if not (
            collectors_stopped
            and retention_stopped
            and diagnostics_stopped
            and ipc_stopped
        ):
            self.logger.critical(
                "Background workers or IPC server are still running. "
                "The database will remain open to avoid "
                "closing it while components may still be using it."
            )
            self.signal_handler.restore()
            self._shutdown_failed = True
            self._running = False
            return

        if self.database is not None:
            self.database.close()
            self.database = None

        self.signal_handler.restore()

        self._shutdown_complete = True
        self._running = False

        self.logger.info("Helix daemon stopped")
