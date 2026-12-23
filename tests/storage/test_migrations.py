import sqlite3
import tempfile
import unittest
from pathlib import Path

from helix.storage.database import Database
from helix.storage.queries import EventFilter, EventQueryService


class DatabaseMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "v1.db"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_v1_migrates_to_v2_and_backfills_fts(self):
        # Create a v1 database manually with one pre-existing event.
        conn = sqlite3.connect(self.db_path)
        conn.executescript(
            """
            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                timestamp_us INTEGER NOT NULL,
                message TEXT NOT NULL,
                priority INTEGER,
                boot_id TEXT,
                hostname TEXT,
                pid INTEGER,
                uid INTEGER,
                gid INTEGER,
                comm TEXT,
                exe TEXT,
                unit TEXT,
                journal_cursor TEXT,
                raw_fields_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE collector_state (
                collector_name TEXT PRIMARY KEY,
                last_cursor TEXT NOT NULL,
                updated_at_us INTEGER NOT NULL
            );
            INSERT INTO events (source, event_type, timestamp_us, message, priority, unit)
            VALUES ('journald.system', 'journal.entry', 1000, 'Legacy v1 kernel panic', 2, 'kernel');
            PRAGMA user_version = 1;
            """
        )
        conn.close()

        # Opening with Database should automatically migrate to v2.
        db = Database(self.db_path)
        try:
            version = db._connection.execute("PRAGMA user_version").fetchone()[0]
            self.assertEqual(version, 2)

            queries = EventQueryService(db)
            results = queries.query_events(EventFilter(search_text="panic"))
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["unit"], "kernel")

            # Verify alerts table exists.
            tables = {
                row[0]
                for row in db._connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            self.assertIn("alerts", tables)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()