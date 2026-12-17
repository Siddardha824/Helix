
from __future__ import annotations

import logging
import signal
from threading import Event
from types import FrameType
from typing import Callable, Any


SignalHandlerFunction = Callable[
    [int, FrameType | None],
    None,
]


class SignalHandler:
    """
    Manage process termination signals for the Helix daemon.

    Signal handlers only request shutdown by setting a threading.Event.
    Actual cleanup is performed by the daemon supervisor.
    """

    _SIGNALS = (
        signal.SIGINT,
        signal.SIGTERM,
    )

    def __init__(
        self,
        stop_event: Event,
        logger: logging.Logger | None = None,
    ) -> None:
        self.stop_event = stop_event
        self.logger = logger or logging.getLogger(__name__)

        self._previous_handlers: dict[
            signal.Signals,
            Any,
        ] = {}

        self._installed = False

    @property
    def installed(self) -> bool:
        """Whether signal handlers are currently installed."""
        return self._installed

    def _handle_signal(
        self,
        signum: int,
        frame: FrameType | None,
    ) -> None:
        """Request daemon shutdown."""

        try:
            signal_name = signal.Signals(signum).name
        except ValueError:
            signal_name = str(signum)

        self.logger.info(
            "Received %s; requesting shutdown",
            signal_name,
        )

        self.stop_event.set()

    def install(self) -> None:
        """
        Install SIGINT and SIGTERM handlers.

        Must be called from the main thread.

        If installation fails partway through, previously modified
        signal handlers are restored.
        """

        if self._installed:
            raise RuntimeError(
                "Signal handlers are already installed"
            )

        try:
            for signum in self._SIGNALS:
                previous = signal.signal(
                    signum,
                    self._handle_signal,
                )

                self._previous_handlers[signum] = previous

        except Exception:
            self.restore()
            raise

        self._installed = True

        self.logger.debug(
            "Signal handlers installed"
        )

    def restore(self) -> None:
        """Restore the original process signal handlers."""

        for signum, previous in reversed(
            list(self._previous_handlers.items())
        ):
            signal.signal(signum, previous)

        self._previous_handlers.clear()
        self._installed = False

        self.logger.debug(
            "Original signal handlers restored"
        )
