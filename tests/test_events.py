import unittest

from helix.core.events import SystemEvent


class TestSystemEvent(unittest.TestCase):

    def test_create_valid_event(self):
        event = SystemEvent(
            source="journald",
            event_type="log_entry",
            timestamp_us=1796083200000000,
            message="NetworkManager started",
            priority=6,
            pid=1234,
            unit="NetworkManager.service",
        )

        self.assertEqual(event.source, "journald")
        self.assertEqual(event.priority, 6)
        self.assertEqual(event.pid, 1234)

    def test_default_values(self):
        event = SystemEvent(
            source="kernel",
            event_type="log_entry",
            timestamp_us=1796083200000000,
            message="Kernel event",
        )

        self.assertIsNone(event.priority)
        self.assertIsNone(event.journal_cursor)
        self.assertEqual(event.raw_fields, {})

    def test_invalid_priority(self):
        with self.assertRaises(ValueError):
            SystemEvent(
                source="journald",
                event_type="log_entry",
                timestamp_us=1796083200000000,
                message="Invalid priority",
                priority=8,
            )

    def test_empty_source(self):
        with self.assertRaises(ValueError):
            SystemEvent(
                source="",
                event_type="log_entry",
                timestamp_us=1796083200000000,
                message="Invalid source",
            )

    def test_negative_timestamp(self):
        with self.assertRaises(ValueError):
            SystemEvent(
                source="journald",
                event_type="log_entry",
                timestamp_us=-1,
                message="Invalid timestamp",
            )

    def test_raw_fields_are_copied(self):
        original = {"MESSAGE": "Test"}

        event = SystemEvent(
            source="journald",
            event_type="log_entry",
            timestamp_us=1796083200000000,
            message="Test",
            raw_fields=original,
        )

        original["MESSAGE"] = "Changed"

        self.assertEqual(event.raw_fields["MESSAGE"], "Test")


if __name__ == "__main__":
    unittest.main()