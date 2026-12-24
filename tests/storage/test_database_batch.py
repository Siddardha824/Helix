
import tempfile
import unittest

from pathlib import Path

from helix.core.events import SystemEvent
from helix.storage.database import Database


class DatabaseBatchTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Database(
            Path(self.temp_dir.name) / "batch-test.db"
        )

    def tearDown(self):
        self.database.close()
        self.temp_dir.cleanup()

    @staticmethod
    def make_event(index, source="journald.system", raw_fields=None):
        return SystemEvent(
            source=source,
            event_type="journal.entry",
            timestamp_us=1_800_000_000_000_000 + index,
            message=f"Test event {index}",
            priority=6,
            journal_cursor=f"cursor-{index}",
            raw_fields=raw_fields or {},
        )

    def test_batch_insert(self):
        events = [
            self.make_event(index)
            for index in range(10)
        ]

        inserted = self.database.store_events(events)

        self.assertEqual(inserted, 10)
        self.assertEqual(self.database.get_event_count(), 10)
        self.assertEqual(
            self.database.get_last_cursor("journald.system"),
            "cursor-9",
        )

    def test_batch_ignores_duplicates(self):
        events = [
            self.make_event(index)
            for index in range(5)
        ]

        self.assertEqual(self.database.store_events(events), 5)

        # Replay the same batch.
        self.assertEqual(self.database.store_events(events), 0)

        self.assertEqual(self.database.get_event_count(), 5)
        self.assertEqual(
            self.database.get_last_cursor("journald.system"),
            "cursor-4",
        )

    def test_batch_with_mixed_duplicates_and_new_events(self):
        original = [
            self.make_event(index)
            for index in range(3)
        ]

        self.database.store_events(original)

        mixed_batch = [
            self.make_event(1),  # Duplicate
            self.make_event(2),  # Duplicate
            self.make_event(3),  # New
            self.make_event(4),  # New
        ]

        inserted = self.database.store_events(mixed_batch)

        self.assertEqual(inserted, 2)
        self.assertEqual(self.database.get_event_count(), 5)
        self.assertEqual(
            self.database.get_last_cursor("journald.system"),
            "cursor-4",
        )

    def test_batch_serialization_failure_inserts_nothing(self):
        events = [
            self.make_event(1),
            self.make_event(
                2,
                raw_fields={"unsupported": object()},
            ),
            self.make_event(3),
        ]

        with self.assertRaises(TypeError):
            self.database.store_events(events)

        self.assertEqual(self.database.get_event_count(), 0)
        self.assertIsNone(
            self.database.get_last_cursor("journald.system")
        )

    def test_single_event_api_still_works(self):
        event = self.make_event(1)

        self.assertTrue(self.database.store_event(event))
        self.assertFalse(self.database.store_event(event))

        self.assertEqual(self.database.get_event_count(), 1)

    def test_empty_batch_and_non_cursor_integrity_error_rollback(self):
        import sqlite3

        self.assertEqual(self.database.store_events([]), 0)

        # Bypass dataclass validation to trigger SQLite CHECK constraint failure.
        bad = self.make_event(2)
        object.__setattr__(bad, "priority", 99)
        with self.assertRaises(sqlite3.IntegrityError):
            self.database.store_events([self.make_event(1), bad])

        self.assertEqual(self.database.get_event_count(), 0)
        self.assertIsNone(self.database.get_last_cursor("journald.system"))

    def test_mixed_source_batch_updates_each_source_checkpoint(self):
        events = [
            self.make_event(1, source="journald.system"),
            self.make_event(2, source="journald.user"),
            self.make_event(3, source="journald.system"),
        ]
        self.assertEqual(self.database.store_events(events), 3)
        self.assertEqual(self.database.get_last_cursor("journald.system"), "cursor-3")
        self.assertEqual(self.database.get_last_cursor("journald.user"), "cursor-2")


if __name__ == "__main__":
    unittest.main()
