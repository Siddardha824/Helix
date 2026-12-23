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


if __name__ == "__main__":
    unittest.main()