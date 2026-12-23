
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


class JournalBatchTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Database(
            Path(self.temp_dir.name) / "batch-test.db"
        )

    def tearDown(self):
        self.database.close()
        self.temp_dir.cleanup()

    @staticmethod
    def make_entry(index):
        return {
            "MESSAGE": f"Journal message {index}",
            "PRIORITY": "6",
            "_BOOT_ID": "test-boot",
            "_HOSTNAME": "test-host",
            "_PID": "1234",
            "__CURSOR": f"cursor-{index}",
            "__REALTIME_TIMESTAMP": datetime(
                2026, 12, 1, 10, 0, index,
                tzinfo=timezone.utc,
            ),
        }

    def test_collects_using_multiple_batches(self):
        entries = [
            self.make_entry(index)
            for index in range(12)
        ]

        collector = JournalCollector(
            self.database,
            scope="system",
            batch_size=5,
        )

        progress = []

        inserted = collector.collect_once(
            FakeReader(entries),
            progress_callback=lambda processed, stored: (
                progress.append((processed, stored))
            ),
        )

        self.assertEqual(inserted, 12)
        self.assertEqual(self.database.get_event_count(), 12)

        self.assertEqual(
            progress,
            [
                (5, 5),
                (10, 10),
                (12, 12),
            ],
        )

        self.assertEqual(
            self.database.get_last_cursor("journald.system"),
            "cursor-11",
        )

    def test_batch_collection_resumes_after_checkpoint(self):
        entries = [
            self.make_entry(index)
            for index in range(8)
        ]

        collector = JournalCollector(
            self.database,
            scope="system",
            batch_size=3,
        )

        self.assertEqual(
            collector.collect_once(FakeReader(entries)),
            8,
        )

        entries.append(self.make_entry(8))

        self.assertEqual(
            collector.collect_once(FakeReader(entries)),
            1,
        )

        self.assertEqual(self.database.get_event_count(), 9)

    def test_invalid_batch_size_is_rejected(self):
        with self.assertRaises(ValueError):
            JournalCollector(
                self.database,
                scope="system",
                batch_size=0,
            )

    def test_max_entries_limits_collection_and_resumes(self):
        entries = [
            self.make_entry(index)
            for index in range(10)
        ]

        collector = JournalCollector(
            self.database,
            scope="system",
            batch_size=3,
        )

        first_count = collector.collect_once(
            FakeReader(entries),
            max_entries=4,
        )

        self.assertEqual(first_count, 4)
        self.assertEqual(self.database.get_event_count(), 4)
        self.assertEqual(
            self.database.get_last_cursor("journald.system"),
            "cursor-3",
        )

        second_count = collector.collect_once(
            FakeReader(entries),
            max_entries=4,
        )

        self.assertEqual(second_count, 4)
        self.assertEqual(self.database.get_event_count(), 8)
        self.assertEqual(
            self.database.get_last_cursor("journald.system"),
            "cursor-7",
        )

        third_count = collector.collect_once(
            FakeReader(entries),
        )

        self.assertEqual(third_count, 2)
        self.assertEqual(self.database.get_event_count(), 10)


    def test_max_entries_rejects_zero(self):
        collector = JournalCollector(
            self.database,
            scope="system",
        )

        with self.assertRaises(ValueError):
            collector.collect_once(
                FakeReader([]),
                max_entries=0,
            )


if __name__ == "__main__":
    unittest.main()
