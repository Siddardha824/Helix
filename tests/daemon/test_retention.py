import tempfile
import unittest
from pathlib import Path

from helix.core.events import SystemEvent
from helix.daemon.retention import (
    MICROSECONDS_PER_SECOND,
    SECONDS_PER_DAY,
    RetentionWorker,
)
from helix.storage.database import Database


class RetentionWorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp_dir.name) / "retention.db")

    def tearDown(self):
        self.db.close()
        self.temp_dir.cleanup()

    def test_prune_once_removes_only_expired_events(self):
        now_us = 100 * SECONDS_PER_DAY * MICROSECONDS_PER_SECOND
        old_us = 60 * SECONDS_PER_DAY * MICROSECONDS_PER_SECOND
        recent_us = 95 * SECONDS_PER_DAY * MICROSECONDS_PER_SECOND

        self.db.store_events([
            SystemEvent(
                source="journald.system",
                event_type="journal.entry",
                timestamp_us=old_us,
                message="Old log",
                journal_cursor="c-old",
            ),
            SystemEvent(
                source="journald.system",
                event_type="journal.entry",
                timestamp_us=recent_us,
                message="Recent log",
                journal_cursor="c-recent",
            ),
        ])

        worker = RetentionWorker(self.db, retention_days=30)
        deleted = worker.prune_once(now_us=now_us)

        self.assertEqual(deleted, 1)
        self.assertEqual(self.db.get_event_count(), 1)

    def test_prune_once_clamps_cutoff_and_vacuums_only_on_delete(self):
        from unittest.mock import patch

        worker = RetentionWorker(self.db, retention_days=30)
        with patch.object(self.db, "incremental_vacuum") as mock_vacuum:
            # now_us smaller than retention window clamps cutoff to 0.
            self.assertEqual(worker.prune_once(now_us=1_000), 0)
            mock_vacuum.assert_not_called()

            self.db.store_event(
                SystemEvent(
                    source="journald.system",
                    event_type="journal.entry",
                    timestamp_us=1_000,
                    message="Expired",
                    journal_cursor="c-exp",
                )
            )
            now_us = 40 * SECONDS_PER_DAY * MICROSECONDS_PER_SECOND
            self.assertEqual(worker.prune_once(now_us=now_us), 1)
            mock_vacuum.assert_called_once()

    def test_validation_and_lifecycle_guards(self):
        with self.assertRaises(ValueError):
            RetentionWorker(self.db, retention_days=0)
        with self.assertRaises(ValueError):
            RetentionWorker(self.db, interval_seconds=0)

        worker = RetentionWorker(self.db, retention_days=30, interval_seconds=60.0)
        with self.assertRaises(ValueError):
            worker.stop(timeout=-1)
        self.assertTrue(worker.stop())
        with self.assertRaises(RuntimeError):
            worker.start()

        live_worker = RetentionWorker(self.db, retention_days=30, interval_seconds=60.0)
        live_worker.start()
        with self.assertRaises(RuntimeError):
            live_worker.start()
        self.assertTrue(live_worker.stop(timeout=2.0))
        with self.assertRaises(RuntimeError):
            live_worker.start()

    def test_start_and_stop_interrupts_sleep(self):
        worker = RetentionWorker(
            self.db,
            retention_days=30,
            interval_seconds=60.0,
        )
        worker.start()
        self.assertTrue(worker.stop(timeout=2.0))


if __name__ == "__main__":
    unittest.main()