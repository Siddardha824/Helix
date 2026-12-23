from __future__ import annotations

import socket
from collections.abc import Callable
from pathlib import Path
from threading import Event
from typing import Any

from helix.ipc.protocol import decode_message, encode_message, get_socket_path


class IPCError(RuntimeError):
    """Raised when the Helix daemon returns an IPC error."""


class IPCClient:
    """Client for talking to the Helix daemon over its Unix domain socket."""

    def __init__(
        self,
        socket_path: str | Path | None = None,
        timeout: float = 5.0,
    ) -> None:
        self.socket_path = (
            Path(socket_path) if socket_path is not None else get_socket_path()
        )
        self.timeout = timeout

    def request(
        self,
        command: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Send a single command and return its result dictionary."""
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect(str(self.socket_path))
            sock.sendall(
                encode_message({"command": command, "params": params or {}})
            )

            with sock.makefile("rb") as reader:
                line = reader.readline()

            if not line:
                raise IPCError("Daemon closed connection without a response")

            response = decode_message(line)
            if not response.get("ok"):
                raise IPCError(response.get("error", "Unknown IPC error"))

            return response["result"]

    def ping(self) -> bool:
        return self.request("ping").get("status") == "pong"

    def get_status(self) -> dict[str, Any]:
        return self.request("get_status")

    def list_alerts(
        self,
        status: str | None = None,
        max_severity: int | None = None,
        unit: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        result = self.request(
            "list_alerts",
            {
                "status": status,
                "max_severity": max_severity,
                "unit": unit,
                "limit": limit,
            },
        )
        return result["alerts"]

    def acknowledge_alert(self, alert_id: int) -> bool:
        return bool(
            self.request("acknowledge_alert", {"alert_id": alert_id})["updated"]
        )

    def resolve_alert(self, alert_id: int) -> bool:
        return bool(
            self.request("resolve_alert", {"alert_id": alert_id})["updated"]
        )

    def query_events(self, **params: Any) -> list[dict[str, Any]]:
        return self.request("query_events", params)["events"]

    def subscribe_alerts(
        self,
        on_alert: Callable[[dict[str, Any]], None],
        stop_event: Event | None = None,
        on_subscribed: Callable[[], None] | None = None,
    ) -> None:
        """Stream live alerts until stop_event is set or the daemon disconnects."""
        stop = stop_event or Event()

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.0)
            sock.connect(str(self.socket_path))
            sock.sendall(
                encode_message({"command": "subscribe_alerts", "params": {}})
            )

            with sock.makefile("rb") as reader:
                ack_line = reader.readline()
                if not ack_line:
                    raise IPCError(
                        "Daemon closed connection before subscription ack"
                    )
                ack = decode_message(ack_line)
                if not ack.get("ok"):
                    raise IPCError(ack.get("error", "Subscription rejected"))

                if on_subscribed is not None:
                    on_subscribed()

                while not stop.is_set():
                    try:
                        line = reader.readline()
                    except socket.timeout:
                        continue
                    except OSError:
                        break

                    if not line:
                        break

                    msg = decode_message(line)
                    if msg.get("type") == "alert":
                        on_alert(msg["data"])
