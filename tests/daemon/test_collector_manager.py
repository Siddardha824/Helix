
import logging
import unittest

from threading import Event
from unittest.mock import MagicMock

from helix.daemon.collector_manager import CollectorManager


class FakeCollector:

    def __init__(
        self,
        run_function=None,
        started_event=None,
    ):
        self.run_function = run_function
        self.started_event = started_event

    def run_forever(self, stop_event=None):
        if self.started_event is not None:
            self.started_event.set()

        if self.run_function is not None:
            self.run_function(stop_event)


class CollectorManagerTests(unittest.TestCase):

    def setUp(self):
        self.database = MagicMock()
        self.logger = logging.getLogger("test.collector_manager")

    def test_start_creates_worker_for_each_scope(self):
        started = {
            "system": Event(),
            "user": Event(),
        }

        def factory(database, scope):
            return FakeCollector(
                run_function=lambda stop_event: stop_event.wait(),
                started_event=started[scope],
            )

        manager = CollectorManager(
            database=self.database,
            collector_factory=factory,
            logger=self.logger,
        )

        manager.start()

        self.assertTrue(started["system"].wait(2))
        self.assertTrue(started["user"].wait(2))
        self.assertTrue(manager.started)
        self.assertTrue(manager.is_running)

        self.assertTrue(manager.stop(timeout=2))
        self.assertFalse(manager.is_running)

    def test_stop_is_safe_before_start(self):
        manager = CollectorManager(
            database=self.database,
            logger=self.logger,
        )

        self.assertTrue(manager.stop(timeout=1))
        self.assertFalse(manager.is_running)

        with self.assertRaises(RuntimeError):
            manager.start()

    def test_start_twice_raises(self):
        started = Event()

        def factory(database, scope):
            return FakeCollector(
                run_function=lambda stop_event: stop_event.wait(),
                started_event=started,
            )

        manager = CollectorManager(
            database=self.database,
            scopes=("system",),
            collector_factory=factory,
            logger=self.logger,
        )

        manager.start()
        self.assertTrue(started.wait(2))

        with self.assertRaises(RuntimeError):
            manager.start()

        self.assertTrue(manager.stop(timeout=2))

    def test_collector_exception_triggers_restart(self):
        second_attempt_started = Event()
        attempts = 0

        def factory(database, scope):
            nonlocal attempts
            attempts += 1

            if attempts == 1:
                return FakeCollector(
                    run_function=lambda stop_event: (
                        (_ for _ in ()).throw(
                            RuntimeError("Simulated collector failure")
                        )
                    )
                )

            return FakeCollector(
                run_function=lambda stop_event: stop_event.wait(),
                started_event=second_attempt_started,
            )

        manager = CollectorManager(
            database=self.database,
            scopes=("system",),
            collector_factory=factory,
            initial_backoff=0.01,
            max_backoff=0.02,
            logger=self.logger,
        )

        manager.start()

        self.assertTrue(second_attempt_started.wait(2))
        self.assertGreaterEqual(attempts, 2)

        self.assertTrue(manager.stop(timeout=2))

    def test_unexpected_collector_exit_triggers_restart(self):
        second_attempt_started = Event()
        attempts = 0

        def factory(database, scope):
            nonlocal attempts
            attempts += 1

            if attempts == 1:
                return FakeCollector()

            return FakeCollector(
                run_function=lambda stop_event: stop_event.wait(),
                started_event=second_attempt_started,
            )

        manager = CollectorManager(
            database=self.database,
            scopes=("system",),
            collector_factory=factory,
            initial_backoff=0.01,
            max_backoff=0.02,
            logger=self.logger,
        )

        manager.start()

        self.assertTrue(second_attempt_started.wait(2))
        self.assertGreaterEqual(attempts, 2)

        self.assertTrue(manager.stop(timeout=2))

    def test_factory_exception_triggers_restart(self):
        second_attempt_started = Event()
        attempts = 0

        def factory(database, scope):
            nonlocal attempts
            attempts += 1

            if attempts == 1:
                raise RuntimeError("Simulated factory failure")

            return FakeCollector(
                run_function=lambda stop_event: stop_event.wait(),
                started_event=second_attempt_started,
            )

        manager = CollectorManager(
            database=self.database,
            scopes=("system",),
            collector_factory=factory,
            initial_backoff=0.01,
            max_backoff=0.02,
            logger=self.logger,
        )

        manager.start()

        self.assertTrue(second_attempt_started.wait(2))
        self.assertGreaterEqual(attempts, 2)

        self.assertTrue(manager.stop(timeout=2))

    def test_shutdown_interrupts_backoff(self):
        failure_occurred = Event()
        attempts = 0

        def factory(database, scope):
            nonlocal attempts
            attempts += 1

            def fail(stop_event):
                failure_occurred.set()
                raise RuntimeError("Simulated failure")

            return FakeCollector(run_function=fail)

        manager = CollectorManager(
            database=self.database,
            scopes=("system",),
            collector_factory=factory,
            initial_backoff=10,
            max_backoff=20,
            logger=self.logger,
        )

        manager.start()
        self.assertTrue(failure_occurred.wait(2))

        # Shutdown must interrupt the 10-second backoff.
        self.assertTrue(manager.stop(timeout=1))

        self.assertEqual(attempts, 1)

    def test_invalid_configuration_is_rejected(self):
        with self.assertRaises(ValueError):
            CollectorManager(
                database=self.database,
                scopes=(),
            )

        with self.assertRaises(ValueError):
            CollectorManager(
                database=self.database,
                scopes=("system", "system"),
            )

        with self.assertRaises(ValueError):
            CollectorManager(
                database=self.database,
                scopes=("invalid",),
            )

        with self.assertRaises(ValueError):
            CollectorManager(
                database=self.database,
                initial_backoff=0,
            )

        with self.assertRaises(ValueError):
            CollectorManager(
                database=self.database,
                initial_backoff=5,
                max_backoff=2,
            )

    def test_stop_timeout_is_validated(self):
        manager = CollectorManager(
            database=self.database,
        )

        with self.assertRaises(ValueError):
            manager.stop(timeout=-1)


if __name__ == "__main__":
    unittest.main()
