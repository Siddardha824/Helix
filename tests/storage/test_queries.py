import tempfile
import unittest
from pathlib import Path

from helix.core.events import SystemEvent
from helix.storage.database import Database
from helix.storage.queries import EventFilter, EventQueryService


class EventQueryServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "queries.db"
        self.db = Database(self.db_path)
        self.queries = EventQueryService(self.db)

        self.db.store_events([
            SystemEvent(
                source="journald.system",
                event_type="journal.entry",
                timestamp_us=1_000_000,
                message="NetworkManager started",
                priority=6,
                boot_id="boot-1",
                unit="NetworkManager.service",
                journal_cursor="c-1",
            ),
            SystemEvent(
                source="journald.system",
                event_type="journal.entry",
                timestamp_us=2_000_000,
                message="Out of memory: Killed process 42",
                priority=2,
                boot_id="boot-1",
                unit="systemd-journald",
                journal_cursor="c-2",
            ),
            SystemEvent(
                source="journald.user",
                event_type="journal.entry",
                timestamp_us=3_000_000,
                message="Failed to start pipewire daemon",
                priority=3,
                boot_id="boot-2",
                unit="pipewire.service",
                journal_cursor="c-3",
            ),
        ])

    def tearDown(self):
        self.db.close()
        self.temp_dir.cleanup()

    def test_filter_by_max_priority(self):
        results = self.queries.query_events(EventFilter(max_priority=3))
        self.assertEqual(len(results), 2)
        self.assertEqual([r["priority"] for r in results], [3, 2])

    def test_fts5_search_with_punctuation(self):
        results = self.queries.query_events(
            EventFilter(search_text="systemd-journald memory:")
        )
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["unit"], "systemd-journald")

    def test_keyset_pagination(self):
        page1 = self.queries.query_events(limit=2)
        self.assertEqual([r["id"] for r in page1], [3, 2])

        page2 = self.queries.query_events(limit=2, before_id=page1[-1]["id"])
        self.assertEqual([r["id"] for r in page2], [1])

    def test_aggregations_and_stats(self):
        self.assertEqual(
            self.queries.get_priority_counts(),
            {2: 1, 3: 1, 6: 1},
        )
        self.assertEqual(
            self.queries.get_top_error_units(max_priority=3),
            [("pipewire.service", 1), ("systemd-journald", 1)],
        )
        self.assertEqual(
            self.queries.get_distinct_boots(),
            ["boot-2", "boot-1"],
        )

        stats = self.queries.get_storage_stats()
        self.assertEqual(stats["total_events"], 3)
        self.assertEqual(stats["oldest_us"], 1_000_000)
        self.assertEqual(stats["newest_us"], 3_000_000)
        self.assertGreater(stats["size_bytes"], 0)

    def test_event_rate_buckets(self):
        buckets = self.queries.get_event_rate_buckets(
            start_us=0,
            end_us=5_000_000,
            bucket_size_us=2_000_000,
        )
        self.assertEqual(buckets, [(0, 1), (2_000_000, 2)])

    def test_prune_events_before_updates_fts(self):
        deleted = self.db.prune_events_before(2_500_000)
        self.assertEqual(deleted, 2)
        self.assertEqual(self.db.get_event_count(), 1)
        self.assertEqual(
            self.queries.query_events(EventFilter(search_text="memory")),
            [],
        )

    def test_additional_filters_validation_and_fts_edge_cases(self):
        with self.assertRaises(ValueError):
            self.queries.query_events(limit=0)
        with self.assertRaises(ValueError):
            self.queries.query_events(limit=5001)
        with self.assertRaises(ValueError):
            self.queries.get_event_rate_buckets(0, 10, bucket_size_us=0)

        self.assertEqual(
            [r["id"] for r in self.queries.query_events(EventFilter(sources=("journald.user",)))],
            [3],
        )
        self.assertEqual(
            [r["id"] for r in self.queries.query_events(EventFilter(priorities=(2,)))],
            [2],
        )
        self.assertEqual(
            [r["id"] for r in self.queries.query_events(EventFilter(units=("NetworkManager.service",)))],
            [1],
        )
        self.assertEqual(
            [r["id"] for r in self.queries.query_events(EventFilter(boot_id="boot-2"))],
            [3],
        )
        self.assertEqual(
            [r["id"] for r in self.queries.query_events(EventFilter(start_us=1_500_000, end_us=2_500_000))],
            [2],
        )
        self.assertEqual(
            [r["id"] for r in self.queries.query_events(after_id=1)],
            [3, 2],
        )
        # Whitespace-only FTS search returns all events; quotes are escaped safely.
        self.assertEqual(
            len(self.queries.query_events(EventFilter(search_text="   "))),
            3,
        )
        self.assertEqual(
            self.queries.query_events(EventFilter(search_text='unclosed"quote')),
            [],
        )

        self.assertEqual(
            self.queries.get_distinct_units(),
            ["NetworkManager.service", "pipewire.service", "systemd-journald"],
        )
        self.assertEqual(
            self.queries.get_priority_counts(start_us=2_000_000, end_us=3_000_000),
            {2: 1, 3: 1},
        )
        self.assertEqual(
            self.queries.get_top_error_units(max_priority=3, start_us=2_500_000),
            [("pipewire.service", 1)],
        )
        self.assertEqual(
            self.queries.get_event_rate_buckets(
                start_us=0, end_us=5_000_000, bucket_size_us=2_000_000, max_priority=3
            ),
            [(2_000_000, 2)],
        )

        # include_raw_fields=False omits raw_fields completely.
        slim = self.queries.query_events(limit=1, include_raw_fields=False)
        self.assertNotIn("raw_fields", slim[0])
        self.assertNotIn("raw_fields_json", slim[0])

        # Internal diagnostics keys are separated from real collectors.
        with self.db._lock:
            self.db._connection.execute(
                "INSERT INTO collector_state (collector_name, last_cursor, updated_at_us) VALUES (?, ?, ?)",
                ("diagnostics.engine", "10", 123),
            )
        stats = self.queries.get_storage_stats()
        collector_names = [c["collector_name"] for c in stats["collectors"]]
        internal_names = [c["collector_name"] for c in stats["internal_state"]]
        self.assertNotIn("diagnostics.engine", collector_names)
        self.assertIn("diagnostics.engine", internal_names)

        # Validation bounds on aggregations.
        with self.assertRaises(ValueError):
            self.queries.get_distinct_units(limit=0)
        with self.assertRaises(ValueError):
            self.queries.get_distinct_boots(limit=0)
        with self.assertRaises(ValueError):
            self.queries.get_top_error_units(max_priority=9)
        with self.assertRaises(ValueError):
            self.queries.get_event_rate_buckets(0, 10, max_priority=8)

    def test_exclude_units_event_context_and_dashboard_summary(self):
        # Insert a NULL-unit kernel-like event to ensure exclude_units preserves NULLs.
        self.db.store_event(
            SystemEvent(
                source="journald.system",
                event_type="journal.entry",
                timestamp_us=2_100_000,
                message="Kernel log without unit",
                priority=2,
                unit=None,
                journal_cursor="c-null",
            )
        )
        filtered = self.queries.query_events(
            EventFilter(exclude_units=("pipewire.service",))
        )
        self.assertEqual(len(filtered), 3)
        self.assertNotIn("pipewire.service", [e["unit"] for e in filtered])

        # Event context returns surrounding events chronologically.
        self.assertIsNone(self.queries.get_event_context(999))
        ctx = self.queries.get_event_context(event_id=2, window_seconds=1, include_raw_fields=False)
        self.assertIsNotNone(ctx)
        assert ctx is not None
        self.assertEqual(ctx["anchor"]["id"], 2)
        self.assertEqual([e["id"] for e in ctx["events"]], [1, 2, 4, 3])
        self.assertNotIn("raw_fields", ctx["events"][0])

        with self.assertRaises(ValueError):
            self.queries.get_event_context(2, window_seconds=-1)
        with self.assertRaises(ValueError):
            self.queries.get_event_context(2, limit=0)

        # Dashboard summary aggregates priority counts, top units, and hourly buckets.
        summary = self.queries.get_dashboard_summary(
            window_hours=24,
            now_us=3_500_000,
            max_error_priority=3,
        )
        self.assertEqual(summary["total_events"], 4)
        self.assertEqual(summary["priority_counts"], {2: 2, 3: 1, 6: 1})
        self.assertEqual(len(summary["hourly_total_buckets"]), 1)
        self.assertEqual(summary["hourly_error_buckets"][0]["count"], 3)
        self.assertEqual(len(summary["top_error_units"]), 2)

        with self.assertRaises(ValueError):
            self.queries.get_dashboard_summary(window_hours=0)
        with self.assertRaises(ValueError):
            self.queries.get_dashboard_summary(max_error_priority=9)


if __name__ == "__main__":
    unittest.main()