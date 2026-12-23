from __future__ import annotations

import logging
import os
import socket
from collections.abc import Callable
from pathlib import Path
from threading import Event, Lock, Thread
from time import monotonic
from typing import Any

from helix.ipc.protocol import MAX_MESSAGE_BYTES, decode_message, encode_message
from helix.storage.alerts import AlertMatch, AlertStore
from helix.storage.queries import EventFilter, EventQueryService


StatusProvider = Callable[[], dict[str, Any]]


class IPCServer:
    """Unix domain socket server for GUI/CLI communication and live alerts."""

    def __init__(
        self,
        socket_path: str | Path,
        alert_store: AlertStore,
        query_service: EventQueryService,
        status_provider: StatusProvider | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.alert_store = alert_store
        self.query_service = query_service
        self.status_provider = status_provider
        self.logger = logger or logging.getLogger(__name__)

        self._stop_event = Event()
        self._lock = Lock()
        self._server_socket: socket.socket | None = None
        self._accept_thread: Thread | None = None
        self._client_sockets: set[socket.socket] = set()
        self._alert_subscribers: set[socket.socket] = set()
        self._started_at: float | None = None

    def start(self) -> None:
        with self._lock:
            if self._accept_thread is not None:
                raise RuntimeError("IPCServer already started")
            if self._stop_event.is_set():
                raise RuntimeError("IPCServer cannot start after shutdown")

            self.socket_path.parent.mkdir(parents=True, exist_ok=True)
            self.socket_path.unlink(missing_ok=True)


            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(self.socket_path))
            os.chmod(self.socket_path, 0o600)
            srv.listen(16)
            srv.settimeout(0.5)

            self._server_socket = srv
            self._started_at = monotonic()

            self._accept_thread = Thread(
                target=self._accept_loop,
                name="helix-ipc-server",
                daemon=False,
            )
            self._accept_thread.start()

        self.logger.info("IPC server listening on %s", self.socket_path)

    def _accept_loop(self) -> None:
        assert self._server_socket is not None
        srv = self._server_socket

        while not self._stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            with self._lock:
                self._client_sockets.add(conn)

            client_thread = Thread(
                target=self._handle_client,
                args=(conn,),
                name="helix-ipc-client",
                daemon=True,
            )
            client_thread.start()

    def _handle_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(1.0)
            with conn.makefile("rb") as reader:
                while not self._stop_event.is_set():
                    try:
                        line = reader.readline(MAX_MESSAGE_BYTES + 1)
                    except socket.timeout:
                        continue
                    except OSError:
                        break

                    if not line:
                        break

                    response = self._dispatch_line(conn, line)
                    try:
                        encoded = encode_message(response)
                    except Exception as exc:
                        self.logger.exception("Failed to encode IPC response")
                        encoded = encode_message(
                            {"ok": False, "error": f"Response encoding error: {exc}"}
                        )

                    try:
                        conn.sendall(encoded)
                    except OSError:
                        break

        finally:
            with self._lock:
                self._alert_subscribers.discard(conn)
                self._client_sockets.discard(conn)
            try:
                conn.close()
            except OSError:
                pass

    def _dispatch_line(
        self,
        conn: socket.socket,
        line: bytes,
    ) -> dict[str, Any]:
        try:
            request = decode_message(line)
        except Exception as exc:
            return {"ok": False, "error": f"Invalid JSON request: {exc}"}

        cmd = request.get("command")
        params = request.get("params") or {}
        if not isinstance(params, dict):
            return {"ok": False, "error": "params must be a JSON object"}

        try:
            if cmd == "ping":
                return {"ok": True, "result": {"status": "pong"}}

            if cmd == "get_status":
                return {"ok": True, "result": self._build_status()}

            if cmd == "list_alerts":
                alerts = self.alert_store.list_alerts(
                    status=params.get("status"),
                    max_severity=params.get("max_severity"),
                    unit=params.get("unit"),
                    limit=int(params.get("limit", 100)),
                )
                return {"ok": True, "result": {"alerts": alerts}}

            if cmd == "acknowledge_alert":
                alert_id = int(params["alert_id"])
                updated = self.alert_store.update_status(alert_id, "acknowledged")
                return {"ok": True, "result": {"updated": updated}}

            if cmd == "resolve_alert":
                alert_id = int(params["alert_id"])
                updated = self.alert_store.update_status(alert_id, "resolved")
                return {"ok": True, "result": {"updated": updated}}

            if cmd == "query_events":
                filters = EventFilter(
                    sources=tuple(params["sources"]) if params.get("sources") else None,
                    priorities=tuple(params["priorities"]) if params.get("priorities") else None,
                    max_priority=params.get("max_priority"),
                    units=tuple(params["units"]) if params.get("units") else None,
                    boot_id=params.get("boot_id"),
                    start_us=params.get("start_us"),
                    end_us=params.get("end_us"),
                    search_text=params.get("search_text"),
                )
                events = self.query_service.query_events(
                    filters=filters,
                    limit=int(params.get("limit", 100)),
                    before_id=params.get("before_id"),
                    after_id=params.get("after_id"),
                )
                if not params.get("include_raw_fields", True):
                    for event in events:
                        event.pop("raw_fields", None)
                return {"ok": True, "result": {"events": events}}


            if cmd == "subscribe_alerts":
                with self._lock:
                    self._alert_subscribers.add(conn)
                return {"ok": True, "result": {"subscribed": True}}

            return {"ok": False, "error": f"Unknown command: {cmd!r}"}

        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _build_status(self) -> dict[str, Any]:
        uptime = (
            round(monotonic() - self._started_at, 2)
            if self._started_at is not None
            else 0.0
        )
        status: dict[str, Any] = {
            "uptime_seconds": uptime,
            "storage": self.query_service.get_storage_stats(),
            "alerts": self.alert_store.get_status_counts(),
        }
        if self.status_provider is not None:
            status["daemon"] = self.status_provider()
        return status

    def broadcast_alert(self, alert_id: int, match: AlertMatch) -> int:
        """Push a newly created alert to all subscribed IPC clients."""
        payload = encode_message({
            "type": "alert",
            "data": {
                "id": alert_id,
                "rule_id": match.rule_id,
                "severity": match.severity,
                "title": match.title,
                "summary": match.summary,
                "unit": match.unit,
                "timestamp_us": match.timestamp_us,
                "sample_event_id": match.sample_event_id,
            },
        })

        with self._lock:
            subscribers = list(self._alert_subscribers)

        delivered = 0
        dead: list[socket.socket] = []

        for conn in subscribers:
            try:
                conn.sendall(payload)
                delivered += 1
            except OSError:
                dead.append(conn)

        if dead:
            with self._lock:
                for conn in dead:
                    self._alert_subscribers.discard(conn)

        return delivered

    def stop(self, timeout: float | None = None) -> bool:
        if timeout is not None and timeout < 0:
            raise ValueError("timeout cannot be negative")

        self._stop_event.set()

        with self._lock:
            srv = self._server_socket
            self._server_socket = None
            clients = list(self._client_sockets)
            self._client_sockets.clear()
            self._alert_subscribers.clear()
            thread = self._accept_thread

        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass

        for conn in clients:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass

        if thread is not None:
            thread.join(timeout=timeout)

        if self.socket_path.exists():
            try:
                self.socket_path.unlink()
            except OSError:
                pass

        stopped = thread is None or not thread.is_alive()
        if stopped:
            self.logger.info("IPC server stopped")
        return stopped