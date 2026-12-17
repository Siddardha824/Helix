
import tempfile
import unittest
from pathlib import Path

from helix.core.events import SystemEvent
from helix.storage.database import Database


class TestDatabase(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temp_dir.name) / "helix.db"
        self.database = Database(self.database_path)

    def tearDown(self):
        self.database.close()
        self.temp_dir.cleanup()

    def create_event(self, cursor=None, message="Test event"):
        return SystemEvent(
            source="journald",
            event_type="log_entry",
            timestamp_us=1796083200000000,
            message=message,
            priority=6,
            boot_id="test-boot-id",
            pid=1234,
            unit="test.service",
            journal_cursor=cursor,
            raw_fields={
                "MESSAGE": message,
                "SYSLOG_IDENTIFIER": "test",
            },
        )

    def test_database_initialization(self):
        count = self.database.get_event_count()
        self.assertEqual(count, 0)

    def test_insert_event(self):
        event = self.create_event()

        result = self.database.store_event(event)

        self.assertTrue(result)
        self.assertEqual(self.database.get_event_count(), 1)

    def test_duplicate_cursor_is_rejected(self):
        event = self.create_event(cursor="cursor-001")

        first = self.database.store_event(event)
        second = self.database.store_event(event)

        self.assertTrue(first)
        self.assertFalse(second)
        self.assertEqual(self.database.get_event_count(), 1)

    def test_checkpoint_is_updated(self):
        event = self.create_event(cursor="cursor-002")

        self.database.store_event(event)

        self.assertEqual(
            self.database.get_last_cursor("journald"),
            "cursor-002",
        )

    def test_duplicate_does_not_regress_checkpoint(self):
        older = self.create_event(cursor="cursor-older")
        newer = self.create_event(cursor="cursor-newer")

        self.database.store_event(older)
        self.database.store_event(newer)

        # The checkpoint is now at the newer event.
        self.assertEqual(
            self.database.get_last_cursor("journald"),
            "cursor-newer",
        )

        # Replaying the older event must not move it backwards.
        result = self.database.store_event(older)

        self.assertFalse(result)
        self.assertEqual(
            self.database.get_last_cursor("journald"),
            "cursor-newer",
        )

    def test_event_persistence(self):
        event = self.create_event(
            cursor="cursor-003",
            message="Persistent event",
        )

        self.database.store_event(event)
        self.database.close()

        self.database = Database(self.database_path)

        self.assertEqual(self.database.get_event_count(), 1)
        self.assertEqual(
            self.database.get_last_cursor("journald"),
            "cursor-003",
        )

    def test_retrieve_event(self):
        event = self.create_event(
            cursor="cursor-004",
            message="Retrieve me",
        )

        self.database.store_event(event)

        stored = self.database.get_event(1)

        self.assertIsNotNone(stored)
        if stored is not None:
            self.assertEqual(stored["message"], "Retrieve me")
            self.assertEqual(stored["priority"], 6)
            self.assertEqual(stored["journal_cursor"], "cursor-004")

    def test_binary_metadata(self):
        event = self.create_event(cursor="cursor-005")
        event.raw_fields = {
            "MESSAGE": b"Binary message",
        }

        self.database.store_event(event)

        stored = self.database.get_event(1)
        self.assertIsNotNone(stored)
        if stored is not None:
            self.assertEqual(
                stored["raw_fields"]["MESSAGE"],
                b"Binary message",
            )


if __name__ == "__main__":
    unittest.main()
