import tempfile
import unittest

from datetime import datetime, timezone
from pathlib import Path

from helix.collectors.journald import JournalCollector
from helix.storage.database import Database


class FakeReader:
    def __init__(self, entries):
        self.entries = entries
        self.index = -1

    def seek_head(self):
        self.index = -1

    def seek_cursor(self, cursor):
        for index, entry in enumerate(self.entries):
            if entry["__CURSOR"] == cursor:
                self.index = index
                return

        raise ValueError("Cursor not found")

    def get_next(self):
        self.index += 1

        if self.index >= len(self.entries):
            return None

        return self.entries[self.index]

    def wait(self, timeout):
        return None


class JournalCollectorTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Database(
            Path(self.temp_dir.name) / "test.db"
        )
        self.database.initialize()

    def tearDown(self):
        self.database.close()
        self.temp_dir.cleanup()

    @staticmethod
    def make_entry(index, priority=6):
        return {
            "MESSAGE": f"Test journal message {index}",
            "PRIORITY": str(priority),
            "_BOOT_ID": "test-boot-id",
            "_HOSTNAME": "test-host",
            "_PID": "1234",
            "_UID": "1000",
            "_GID": "1000",
            "_COMM": "test-process",
            "_EXE": "/usr/bin/test-process",
            "_SYSTEMD_UNIT": "test.service",
            "__CURSOR": f"test-cursor-{index}",
            "__REALTIME_TIMESTAMP": datetime(
                2026, 12, 1, 10, 0, index,
                tzinfo=timezone.utc,
            ),
        }

    def test_collects_all_entries(self):
        entries = [
            self.make_entry(index)
            for index in range(5)
        ]

        collector = JournalCollector(
            self.database,
            scope="system",
        )

        count = collector.collect_once(FakeReader(entries))

        self.assertEqual(count, 5)
        self.assertEqual(self.database.get_event_count(), 5)

    def test_collects_every_priority(self):
        entries = [
            self.make_entry(index, priority=index)
            for index in range(8)
        ]

        collector = JournalCollector(
            self.database,
            scope="system",
        )

        collector.collect_once(FakeReader(entries))

        priorities = {
            self.database.get_event(index + 1)["priority"] # type: ignore
            for index in range(8)
        }

        self.assertEqual(priorities, set(range(8)))

    def test_preserves_event_metadata(self):
        collector = JournalCollector(
            self.database,
            scope="system",
        )

        collector.collect_once(
            FakeReader([self.make_entry(1, priority=3)])
        )

        event = self.database.get_event(1)
        self.assertIsNotNone(event)
        if event is not None:
            self.assertEqual(event["source"], "journald.system")
            self.assertEqual(event["event_type"], "journal.entry")
            self.assertEqual(event["message"], "Test journal message 1")
            self.assertEqual(event["priority"], 3)
            self.assertEqual(event["pid"], 1234)
            self.assertEqual(event["uid"], 1000)
            self.assertEqual(event["unit"], "test.service")
            self.assertEqual(
                event["journal_cursor"],
                "test-cursor-1",
            )

    def test_resumes_from_saved_cursor(self):
        entries = [
            self.make_entry(index)
            for index in range(3)
        ]

        collector = JournalCollector(
            self.database,
            scope="system",
        )

        first_count = collector.collect_once(
            FakeReader(entries)
        )

        self.assertEqual(first_count, 3)

        entries.append(self.make_entry(3))

        second_count = collector.collect_once(
            FakeReader(entries)
        )

        self.assertEqual(second_count, 1)
        self.assertEqual(self.database.get_event_count(), 4)

    def test_separate_system_and_user_checkpoints(self):
        system_collector = JournalCollector(
            self.database,
            scope="system",
        )

        user_collector = JournalCollector(
            self.database,
            scope="user",
        )

        system_collector.collect_once(
            FakeReader([self.make_entry(1)])
        )

        user_collector.collect_once(
            FakeReader([self.make_entry(2)])
        )

        self.assertEqual(
            self.database.get_last_cursor("journald.system"),
            "test-cursor-1",
        )

        self.assertEqual(
            self.database.get_last_cursor("journald.user"),
            "test-cursor-2",
        )

    def test_missing_cursor_falls_back_to_journal_head(self):
        collector = JournalCollector(
            self.database,
            scope="system",
        )

        # First establish a checkpoint.
        collector.collect_once(
            FakeReader([self.make_entry(1)])
        )

        # Simulate a journal where that cursor no longer exists.
        entries = [
            self.make_entry(1),
            self.make_entry(2),
        ]

        count = collector.collect_once(
            FakeReader(entries)
        )

        # The old entry is deduplicated; the new one is inserted.
        self.assertEqual(count, 1)
        self.assertEqual(self.database.get_event_count(), 2)


if __name__ == "__main__":
    unittest.main()