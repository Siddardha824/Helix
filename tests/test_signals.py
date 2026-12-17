
import signal
import unittest

from threading import Event
from unittest.mock import patch

from helix.daemon.signals import SignalHandler


class SignalHandlerTests(unittest.TestCase):

    def setUp(self):
        self.stop_event = Event()
        self.handler = SignalHandler(self.stop_event)

    @patch("helix.daemon.signals.signal.signal")
    def test_install_registers_sigint_and_sigterm(
        self,
        mock_signal,
    ):
        self.handler.install()

        self.assertTrue(self.handler.installed)

        registered_signals = [
            call.args[0]
            for call in mock_signal.call_args_list
        ]

        self.assertEqual(
            registered_signals,
            [signal.SIGINT, signal.SIGTERM],
        )

    @patch("helix.daemon.signals.signal.signal")
    def test_sigint_requests_shutdown(self, mock_signal):
        self.handler.install()

        self.handler._handle_signal(
            signal.SIGINT,
            None,
        )

        self.assertTrue(self.stop_event.is_set())

    @patch("helix.daemon.signals.signal.signal")
    def test_sigterm_requests_shutdown(self, mock_signal):
        self.handler.install()

        self.handler._handle_signal(
            signal.SIGTERM,
            None,
        )

        self.assertTrue(self.stop_event.is_set())

    @patch("helix.daemon.signals.signal.signal")
    def test_restore_restores_previous_handlers(
        self,
        mock_signal,
    ):
        previous_handler = signal.SIG_DFL
        mock_signal.return_value = previous_handler

        self.handler.install()
        self.handler.restore()

        self.assertFalse(self.handler.installed)

        self.assertEqual(
            mock_signal.call_count,
            4,
        )

        self.assertEqual(
            mock_signal.call_args_list[-2].args,
            (signal.SIGTERM, previous_handler),
        )

        self.assertEqual(
            mock_signal.call_args_list[-1].args,
            (signal.SIGINT, previous_handler),
        )

    @patch("helix.daemon.signals.signal.signal")
    def test_install_twice_raises(self, mock_signal):
        self.handler.install()

        with self.assertRaises(RuntimeError):
            self.handler.install()

    @patch("helix.daemon.signals.signal.signal")
    def test_restore_is_idempotent(self, mock_signal):
        self.handler.install()

        self.handler.restore()
        self.handler.restore()

        self.assertFalse(self.handler.installed)

    @patch("helix.daemon.signals.signal.signal")
    def test_failed_install_restores_previous_handlers(
        self,
        mock_signal,
    ):
        mock_signal.side_effect = [
            signal.SIG_DFL,
            ValueError("Signal installation failed"),
            None,
        ]

        with self.assertRaises(ValueError):
            self.handler.install()

        self.assertFalse(self.handler.installed)

        self.assertEqual(
            mock_signal.call_args_list[-1].args,
            (signal.SIGINT, signal.SIG_DFL),
        )


if __name__ == "__main__":
    unittest.main()
