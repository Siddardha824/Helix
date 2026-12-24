import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Event

from helix.collectors.journald import (
    JournalCollector,
    _decode,
    _normalize_raw_value,
    _timestamp_to_us,
    _to_int,
)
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

    def test_invalid_constructor_arguments(self):
        with self.assertRaises(ValueError):
            JournalCollector(self.database, scope="invalid")
        with self.assertRaises(ValueError):
            JournalCollector(self.database, scope="system", wait_timeout=0)

    def test_position_reader_skips_returned_checkpoint_entry(self):
        collector = JournalCollector(self.database, scope="system")
        entry0 = self.make_entry(0)
        entry1 = self.make_entry(1)
        collector.collect_once(FakeReader([entry0]))

        class ReturnsCheckpointReader(FakeReader):
            def seek_cursor(self, cursor):
                self.index = -1  # next get_next() returns entry0 (same cursor)

        count = collector.collect_once(ReturnsCheckpointReader([entry0, entry1]))
        self.assertEqual(count, 1)
        self.assertEqual(self.database.get_event_count(), 2)

    def test_unit_falls_back_from_systemd_unit_to_unit_field(self):
        collector = JournalCollector(self.database, scope="system")
        entry = self.make_entry(1)
        del entry["_SYSTEMD_UNIT"]
        entry["UNIT"] = "fallback.service"
        collector.collect_once(FakeReader([entry]))
        stored = self.database.get_event(1)
        assert stored is not None
        self.assertEqual(stored["unit"], "fallback.service")

    def test_run_forever_flushes_waits_and_stops(self):
        entries = [self.make_entry(0), self.make_entry(1)]
        stop_event = Event()
        progress = []

        class LiveFakeReader(FakeReader):
            def __init__(self, initial):
                super().__init__(initial)
                self.waits = 0

            def get_next(self):
                if self.index + 1 >= len(self.entries):
                    return None
                self.index += 1
                return self.entries[self.index]

            def wait(self, timeout):
                self.waits += 1
                if self.waits == 1:
                    self.entries.append(JournalCollectorTests.make_entry(2))
                else:
                    stop_event.set()

        reader = LiveFakeReader(entries)
        collector = JournalCollector(
            self.database,
            scope="system",
            batch_size=2,
            reader_factory=lambda _flags: reader,
        )

        # Patch _create_reader so test doesn't depend on python-systemd package.
        collector._create_reader = lambda: reader  # type: ignore[method-assign]
        collector.run_forever(
            stop_event=stop_event,
            progress_callback=lambda p, i: progress.append((p, i)),
        )

        self.assertEqual(self.database.get_event_count(), 3)
        self.assertEqual(reader.waits, 2)
        self.assertEqual(progress, [(2, 2), (3, 3)])

    def test_malformed_entry_skipped_and_batch_size_one_with_prefetch(self):
        good1 = self.make_entry(0)
        bad = {"MESSAGE": "missing timestamp", "__CURSOR": "bad-cursor"}
        good2 = self.make_entry(1)
        collector = JournalCollector(self.database, scope="system", batch_size=1)
        inserted = collector.collect_once(FakeReader([good1, bad, good2]))
        self.assertEqual(inserted, 2)
        self.assertEqual(self.database.get_event_count(), 2)

        # Verify custom reader_factory works without importing systemd.journal.
        import sys
        from unittest.mock import patch

        with patch.dict(sys.modules, {"systemd": None}):
            custom_reader = FakeReader([self.make_entry(2)])
            custom = JournalCollector(
                self.database,
                scope="user",
                batch_size=1,
                reader_factory=lambda _flags: custom_reader,
            )
            self.assertEqual(custom.collect_once(), 1)


class JournalHelperTests(unittest.TestCase):
    def test_decode_variants(self):
        self.assertIsNone(_decode(None))
        self.assertEqual(_decode(b"hello\xff"), "hello\ufffd")
        sample_uuid = uuid.uuid4()
        self.assertEqual(_decode(sample_uuid), str(sample_uuid))
        self.assertEqual(_decode(123), "123")

    def test_to_int_variants(self):
        self.assertIsNone(_to_int(None))
        self.assertEqual(_to_int(b"42"), 42)
        self.assertIsNone(_to_int(b"\xff"))
        self.assertIsNone(_to_int("not-an-int"))

    def test_timestamp_to_us_variants(self):
        dt = datetime(1970, 1, 1, 0, 0, 5, 123, tzinfo=timezone.utc)
        self.assertEqual(_timestamp_to_us(dt), 5_000_123)
        naive = datetime(2026, 1, 1, 0, 0, 0)
        self.assertIsInstance(_timestamp_to_us(naive), int)
        self.assertEqual(_timestamp_to_us(999), 999)
        with self.assertRaises(TypeError):
            _timestamp_to_us(True)
        with self.assertRaises(TypeError):
            _timestamp_to_us("invalid")

    def test_normalize_raw_value_variants(self):
        dt = datetime(2026, 1, 1, tzinfo=timezone.utc)
        u = uuid.uuid4()

        class Custom:
            def __str__(self):
                return "custom-value"

        self.assertEqual(_normalize_raw_value(dt), dt.isoformat())
        self.assertEqual(_normalize_raw_value(timedelta(seconds=2.5)), {"seconds": 2.5})
        self.assertEqual(_normalize_raw_value(u), str(u))
        self.assertEqual(_normalize_raw_value(b"\x01\x02"), b"\x01\x02")
        self.assertEqual(
            _normalize_raw_value({"k": (1, Custom())}),
            {"k": [1, "custom-value"]},
        )


if __name__ == "__main__":
    unittest.main()