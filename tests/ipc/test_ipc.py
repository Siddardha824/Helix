import tempfile
import unittest
import time
from pathlib import Path
from threading import Event, Thread
from unittest.mock import MagicMock

from helix.core.events import SystemEvent
from helix.daemon.supervisor import DaemonSupervisor
from helix.ipc.client import IPCClient, IPCError
from helix.ipc.notifier import DesktopNotifier
from helix.ipc.protocol import decode_message, encode_message, get_socket_path
from helix.ipc.server import IPCServer
from helix.storage.alerts import AlertMatch, AlertStore
from helix.storage.database import Database
from helix.storage.queries import EventQueryService


class ProtocolTests(unittest.TestCase):

    def test_socket_path_precedence(self):
        self.assertEqual(
            get_socket_path(
                {
                    "HELIX_SOCKET_PATH": "/tmp/custom.sock",
                    "XDG_RUNTIME_DIR": "/run/user/1000",
                }
            ),
            Path("/tmp/custom.sock"),
        )
        self.assertEqual(
            get_socket_path({"XDG_RUNTIME_DIR": "/run/user/1000"}),
            Path("/run/user/1000/helix/helix.sock"),
        )

    def test_encode_decode_roundtrip(self):
        raw = encode_message({"command": "ping", "params": {}})
        self.assertTrue(raw.endswith(b"\n"))
        self.assertEqual(
            decode_message(raw),
            {"command": "ping", "params": {}},
        )

    def test_socket_path_fallback_and_decode_validation(self):
        import os
        from helix.ipc.protocol import MAX_MESSAGE_BYTES

        self.assertEqual(
            get_socket_path({}),
            Path(f"/tmp/helix-{os.getuid()}") / "helix.sock",
        )
        self.assertEqual(
            get_socket_path({"HELIX_SOCKET_PATH": "~/custom.sock"}),
            Path.home() / "custom.sock",
        )
        with self.assertRaises(ValueError):
            decode_message(b"x" * (MAX_MESSAGE_BYTES + 1))
        with self.assertRaises(ValueError):
            decode_message(b"[1, 2, 3]\n")
        with self.assertRaises(ValueError):
            encode_message({"bad": float("nan")})
        self.assertEqual(
            get_socket_path({"HELIX_SOCKET_PATH": "  ", "XDG_RUNTIME_DIR": "/run/user/1000"}),
            Path("/run/user/1000/helix/helix.sock"),
        )


class IPCServerClientTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        base = Path(self.temp_dir.name)
        self.db = Database(base / "ipc.db")
        self.socket_path = base / "helix.sock"
        self.alert_store = AlertStore(self.db)
        self.query_service = EventQueryService(self.db)

        self.db.store_events([
            SystemEvent(
                source="journald.system",
                event_type="journal.entry",
                timestamp_us=1_000_000,
                message="Disk I/O error on sda1",
                priority=2,
                unit="kernel",
                journal_cursor="c-1",
            ),
            SystemEvent(
                source="journald.user",
                event_type="journal.entry",
                timestamp_us=2_000_000,
                message="PipeWire started",
                priority=6,
                unit="pipewire.service",
                journal_cursor="c-2",
            ),
        ])

        self.server = IPCServer(
            socket_path=self.socket_path,
            alert_store=self.alert_store,
            query_service=self.query_service,
            status_provider=lambda: {"running": True},
        )
        self.server.start()
        self.client = IPCClient(socket_path=self.socket_path)

    def tearDown(self):
        self.server.stop(timeout=2.0)
        self.db.close()
        self.temp_dir.cleanup()

    def test_ping_and_status(self):
        self.assertTrue(self.client.ping())

        status = self.client.get_status()
        self.assertEqual(status["storage"]["total_events"], 2)
        self.assertEqual(status["daemon"], {"running": True})

    def test_query_events_via_ipc(self):
        events = self.client.query_events(max_priority=3)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["unit"], "kernel")

        fts_events = self.client.query_events(search_text="PipeWire")
        self.assertEqual(len(fts_events), 1)
        self.assertEqual(fts_events[0]["unit"], "pipewire.service")

    def test_query_events_serializes_binary_raw_fields(self):
        self.db.store_event(
            SystemEvent(
                source="journald.system",
                event_type="journal.entry",
                timestamp_us=3_000_000,
                message="Process dumped core",
                priority=2,
                unit="systemd-coredump@0-1-123_456-0.service",
                journal_cursor="c-bin",
                raw_fields={"COREDUMP_PROC_AUXV": b"\x00\x01\xfe\xff"},
            )
        )

        events = self.client.query_events(search_text="dumped core")
        self.assertEqual(len(events), 1)
        self.assertEqual(
            events[0]["raw_fields"]["COREDUMP_PROC_AUXV"],
            b"\x00\x01\xfe\xff",
        )

        slim = self.client.query_events(
            search_text="dumped core",
            include_raw_fields=False,
        )
        self.assertNotIn("raw_fields", slim[0])

    def test_alert_lifecycle_commands(self):
        alert_id, _ = self.alert_store.record_alert(
            AlertMatch(
                rule_id="kernel.hardware",
                severity=2,
                title="Disk / Filesystem I/O Error",
                summary="Disk I/O error on sda1",
                timestamp_us=1_000_000,
                unit="kernel",
            )
        )

        open_alerts = self.client.list_alerts(status="open")
        self.assertEqual(len(open_alerts), 1)
        self.assertEqual(open_alerts[0]["id"], alert_id)

        self.assertTrue(self.client.acknowledge_alert(alert_id))
        self.assertEqual(len(self.client.list_alerts(status="acknowledged")), 1)

        self.assertTrue(self.client.resolve_alert(alert_id))
        self.assertEqual(len(self.client.list_alerts(status="resolved")), 1)

    def test_unknown_command_raises_ipc_error(self):
        with self.assertRaises(IPCError):
            self.client.request("does_not_exist")

    def test_subscribe_alerts_receives_live_broadcast(self):
        subscribed = Event()
        received_event = Event()
        stop_event = Event()
        received: list[dict] = []

        def on_alert(data: dict) -> None:
            received.append(data)
            received_event.set()
            stop_event.set()

        subscriber = Thread(
            target=self.client.subscribe_alerts,
            kwargs={
                "on_alert": on_alert,
                "stop_event": stop_event,
                "on_subscribed": subscribed.set,
            },
            daemon=True,
        )
        subscriber.start()

        self.assertTrue(subscribed.wait(2.0))

        match = AlertMatch(
            rule_id="kernel.hardware",
            severity=2,
            title="Out of Memory (OOM Killer)",
            summary="Killed process 999",
            timestamp_us=3_000_000,
            unit="kernel",
            sample_event_id=1,
        )
        delivered = self.server.broadcast_alert(42, match)

        self.assertEqual(delivered, 1)
        self.assertTrue(received_event.wait(2.0))
        subscriber.join(timeout=2.0)

        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["id"], 42)
        self.assertEqual(received[0]["rule_id"], "kernel.hardware")

    def test_stop_removes_socket_file(self):
        self.assertTrue(self.socket_path.exists())
        self.assertTrue(self.server.stop(timeout=2.0))
        self.assertFalse(self.socket_path.exists())

    def test_socket_permissions_and_lifecycle_guards(self):
        import stat

        mode = stat.S_IMODE(self.socket_path.stat().st_mode)
        self.assertEqual(mode, 0o600)
        with self.assertRaises(RuntimeError):
            self.server.start()
        with self.assertRaises(ValueError):
            self.server.stop(timeout=-1)
        self.assertTrue(self.server.stop(timeout=2.0))
        with self.assertRaises(RuntimeError):
            self.server.start()

    def test_malformed_requests_and_filter_passthrough(self):
        import socket

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(2.0)
            sock.connect(str(self.socket_path))
            sock.sendall(b"{not-json}\n")
            resp = decode_message(sock.recv(4096))
            self.assertFalse(resp["ok"])
            self.assertIn("Invalid JSON", resp["error"])

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(2.0)
            sock.connect(str(self.socket_path))
            sock.sendall(encode_message({"command": "ping", "params": ["bad"]}))
            resp = decode_message(sock.recv(4096))
            self.assertFalse(resp["ok"])
            self.assertIn("params must be a JSON object", resp["error"])

        # Query filters forwarded properly.
        filtered = self.client.query_events(
            sources=["journald.user"],
            units=["pipewire.service"],
            priorities=[6],
            start_us=1_500_000,
            end_us=2_500_000,
        )
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["unit"], "pipewire.service")

        # list_alerts filter passthrough.
        self.alert_store.record_alert(
            AlertMatch(
                rule_id="r1",
                severity=1,
                title="Critical",
                summary="boom",
                timestamp_us=1_000,
                unit="kernel",
            )
        )
        self.alert_store.record_alert(
            AlertMatch(
                rule_id="r2",
                severity=4,
                title="Warn",
                summary="meh",
                timestamp_us=2_000,
                unit="app.service",
            )
        )
        self.assertEqual(len(self.client.list_alerts(max_severity=2)), 1)
        self.assertEqual(len(self.client.list_alerts(unit="app.service")), 1)

    def test_broadcast_prunes_dead_subscribers(self):
        dead = MagicMock()
        dead.sendall.side_effect = OSError("broken pipe")
        with self.server._lock:
            self.server._alert_subscribers.add(dead)

        match = AlertMatch(
            rule_id="kernel.hardware",
            severity=2,
            title="OOM",
            summary="killed",
            timestamp_us=1_000,
            unit="kernel",
        )
        self.assertEqual(self.server.broadcast_alert(99, match), 0)
        with self.server._lock:
            self.assertNotIn(dead, self.server._alert_subscribers)

    def test_bool_ids_rejected_and_oversize_request_closes_cleanly(self):
        import socket
        from helix.ipc.protocol import MAX_MESSAGE_BYTES

        with self.assertRaises(IPCError):
            self.client.request("acknowledge_alert", {"alert_id": True})
        with self.assertRaises(IPCError):
            self.client.request("list_alerts", {"limit": False})
        with self.assertRaises(ValueError):
            IPCServer(
                socket_path=self.socket_path,
                alert_store=self.alert_store,
                query_service=self.query_service,
                max_clients=0,
            )

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(2.0)
            sock.connect(str(self.socket_path))
            # Send oversize chunk with no newline; server must reject and close.
            sock.sendall(b"a" * (MAX_MESSAGE_BYTES + 16))
            resp = decode_message(sock.recv(4096))
            self.assertFalse(resp["ok"])
            self.assertIn("maximum allowed size", resp["error"])
            self.assertEqual(sock.recv(1024), b"")


class SupervisorPhase4WiringTests(unittest.TestCase):

    def test_supervisor_wires_diagnostics_to_ipc_and_notifier(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            db_path = base / "helix.db"
            sock_path = base / "helix.sock"

            fake_manager = MagicMock()
            fake_manager.is_running = True
            fake_manager.stop.return_value = True

            notified: list[int] = []
            notifier = MagicMock(spec=DesktopNotifier)
            notifier.notify_alert.side_effect = (
                lambda alert_id, match: notified.append(alert_id) or True
            )

            supervisor = DaemonSupervisor(
                database_path=db_path,
                collector_manager_factory=lambda database: fake_manager,
                retention_days=None,
                enable_diagnostics=True,
                socket_path=sock_path,
                enable_ipc=True,
                enable_daemon_notifications=True,
                notifier=notifier,
            )

            # Avoid installing process signals from a worker thread.
            supervisor.signal_handler = MagicMock()

            runner = Thread(target=supervisor.run, daemon=True)
            runner.start()

            try:
                client = IPCClient(socket_path=sock_path)
                # Wait until IPC socket is ready.
                deadline_ready = Event()
                for _ in range(50):
                    try:
                        if client.ping():
                            deadline_ready.set()
                            break
                    except OSError:
                        deadline_ready.wait(0.05)

                self.assertTrue(deadline_ready.is_set())

                subscribed = Event()
                alert_arrived = Event()
                sub_stop = Event()
                streamed: list[dict] = []

                def on_alert(data: dict) -> None:
                    streamed.append(data)
                    alert_arrived.set()
                    sub_stop.set()

                sub_thread = Thread(
                    target=client.subscribe_alerts,
                    kwargs={
                        "on_alert": on_alert,
                        "stop_event": sub_stop,
                        "on_subscribed": subscribed.set,
                    },
                    daemon=True,
                )
                sub_thread.start()
                self.assertTrue(subscribed.wait(2.0))

                assert supervisor.database is not None
                assert supervisor.diagnostics_worker is not None

                supervisor.diagnostics_worker.process_once()

                supervisor.database.store_event(
                    SystemEvent(
                        source="journald.system",
                        event_type="journal.entry",
                        timestamp_us=time.time_ns() // 1000,
                        message="Out of memory: Killed process 123 (chrome)",
                        priority=2,
                        unit="kernel",
                        journal_cursor="c-oom",
                    )
                )

                supervisor.diagnostics_worker.process_once()

                self.assertTrue(alert_arrived.wait(2.0))
                sub_thread.join(timeout=2.0)

                self.assertEqual(len(streamed), 1)
                self.assertEqual(streamed[0]["rule_id"], "kernel.hardware")
                self.assertEqual(notified, [streamed[0]["id"]])
            finally:
                supervisor.request_shutdown()
                runner.join(timeout=5.0)

            self.assertTrue(supervisor.shutdown_complete)
            self.assertFalse(sock_path.exists())


if __name__ == "__main__":
    unittest.main()
