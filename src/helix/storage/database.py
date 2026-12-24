
import base64
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote

from helix.core.events import SystemEvent


def _json_default(value: Any) -> Any:
    """Serialize values that JSON does not support natively."""

    if isinstance(value, bytes):
        return {
            "__helix_bytes_base64__": base64.b64encode(value).decode("ascii")
        }

    raise TypeError(
        f"Unsupported value in event metadata: {type(value).__name__}"
    )


def _json_object_hook(value: dict[str, Any]) -> Any:
    """Restore byte values serialized by _json_default."""

    encoded = value.get("__helix_bytes_base64__")

    if len(value) == 1 and isinstance(encoded, str):
        return base64.b64decode(encoded)

    return value


class Database:
    """Persistent SQLite storage for Helix system events."""

    SCHEMA_VERSION = 2

    _INSERT_EVENT = """
        INSERT INTO events (
            source,
            event_type,
            timestamp_us,
            message,
            priority,
            boot_id,
            hostname,
            pid,
            uid,
            gid,
            comm,
            exe,
            unit,
            journal_cursor,
            raw_fields_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = str(database_path)
        self._lock = threading.RLock()

        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(
                parents=True,
                exist_ok=True,
            )

        self._connection = sqlite3.connect(
            self.database_path,
            timeout=10.0,
            isolation_level=None,
            check_same_thread=False,
        )

        self._connection.row_factory = sqlite3.Row

        try:
            with self._lock:
                self._connection.execute("PRAGMA foreign_keys = ON")
                self._connection.execute("PRAGMA busy_timeout = 10000")

                if self.database_path != ":memory:":
                    self._connection.execute("PRAGMA journal_mode = WAL")
                    self._connection.execute("PRAGMA synchronous = NORMAL")
                    self._connection.execute("PRAGMA auto_vacuum = INCREMENTAL")

                self.initialize()
        except Exception:
            self._connection.close()
            raise

    @classmethod
    def open_readonly(cls, database_path: str | Path) -> "Database":
        """
        Open an existing Helix database strictly read-only (no migrations/writes).

        Safe for GUI/CLI readers running alongside the daemon in WAL mode.
        """
        path = Path(database_path).expanduser().resolve()
        if not path.exists():
            raise FileNotFoundError(f"Database not found: {path}")

        instance = cls.__new__(cls)
        instance.database_path = str(path)
        instance._lock = threading.RLock()

        uri = f"file:{quote(str(path))}?mode=ro"
        instance._connection = sqlite3.connect(
            uri,
            uri=True,
            timeout=10.0,
            isolation_level=None,
            check_same_thread=False,
        )
        instance._connection.row_factory = sqlite3.Row
        try:
            with instance._lock:
                instance._connection.execute("PRAGMA busy_timeout = 10000")
                instance._connection.execute("PRAGMA query_only = ON")
        except Exception:
            instance._connection.close()
            raise
        return instance

    def initialize(self) -> None:
        """Create or migrate the database schema to SCHEMA_VERSION."""

        with self._lock:
            version = self._connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]

            if version > self.SCHEMA_VERSION:
                raise RuntimeError(
                    f"Database schema version {version} is newer than "
                    f"supported version {self.SCHEMA_VERSION}"
                )

            if version < 1:
                self._migrate_to_v1()

            if version < 2:
                self._migrate_to_v2()

    def _migrate_to_v1(self) -> None:
        """Initial schema: events and collector_state."""
        self._connection.executescript(
            """
            BEGIN IMMEDIATE;

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                timestamp_us INTEGER NOT NULL
                    CHECK (timestamp_us >= 0),

                message TEXT NOT NULL,
                priority INTEGER
                    CHECK (
                        priority IS NULL
                        OR priority BETWEEN 0 AND 7
                    ),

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

            CREATE UNIQUE INDEX IF NOT EXISTS
                idx_events_source_cursor
            ON events(source, journal_cursor)
            WHERE journal_cursor IS NOT NULL;

            CREATE INDEX IF NOT EXISTS
                idx_events_timestamp
            ON events(timestamp_us);

            CREATE INDEX IF NOT EXISTS
                idx_events_source
            ON events(source);

            CREATE TABLE IF NOT EXISTS collector_state (
                collector_name TEXT PRIMARY KEY,
                last_cursor TEXT NOT NULL,
                updated_at_us INTEGER NOT NULL
            );

            PRAGMA user_version = 1;

            COMMIT;
            """
        )

    def _migrate_to_v2(self) -> None:
        """Add query indexes, FTS5 search index, and alerts table."""
        self._connection.executescript(
            """
            BEGIN IMMEDIATE;

            CREATE INDEX IF NOT EXISTS
                idx_events_priority_timestamp
            ON events(priority, timestamp_us);

            CREATE INDEX IF NOT EXISTS
                idx_events_unit_timestamp
            ON events(unit, timestamp_us);

            CREATE INDEX IF NOT EXISTS
                idx_events_boot_id
            ON events(boot_id);

            CREATE VIRTUAL TABLE IF NOT EXISTS events_fts
            USING fts5(
                message,
                unit,
                content='events',
                content_rowid='id'
            );

            CREATE TRIGGER IF NOT EXISTS events_ai
            AFTER INSERT ON events BEGIN
                INSERT INTO events_fts(rowid, message, unit)
                VALUES (new.id, new.message, COALESCE(new.unit, ''));
            END;

            CREATE TRIGGER IF NOT EXISTS events_ad
            AFTER DELETE ON events BEGIN
                INSERT INTO events_fts(events_fts, rowid, message, unit)
                VALUES ('delete', old.id, old.message, COALESCE(old.unit, ''));
            END;

            CREATE TRIGGER IF NOT EXISTS events_au
            AFTER UPDATE ON events BEGIN
                INSERT INTO events_fts(events_fts, rowid, message, unit)
                VALUES ('delete', old.id, old.message, COALESCE(old.unit, ''));
                INSERT INTO events_fts(rowid, message, unit)
                VALUES (new.id, new.message, COALESCE(new.unit, ''));
            END;

            -- Rebuild FTS5 index idempotently for any pre-existing v1 rows.
            INSERT INTO events_fts(events_fts) VALUES('rebuild');

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id TEXT NOT NULL,
                severity INTEGER NOT NULL
                    CHECK (severity BETWEEN 0 AND 7),
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                unit TEXT,
                first_seen_us INTEGER NOT NULL
                    CHECK (first_seen_us >= 0),
                last_seen_us INTEGER NOT NULL
                    CHECK (last_seen_us >= 0),
                occurrence_count INTEGER NOT NULL DEFAULT 1
                    CHECK (occurrence_count >= 1),
                status TEXT NOT NULL DEFAULT 'open'
                    CHECK (status IN ('open', 'acknowledged', 'resolved')),
                sample_event_id INTEGER
                    REFERENCES events(id) ON DELETE SET NULL
            );

            CREATE INDEX IF NOT EXISTS
                idx_alerts_status_last_seen
            ON alerts(status, last_seen_us DESC);

            CREATE INDEX IF NOT EXISTS
                idx_alerts_rule_unit_status
            ON alerts(rule_id, unit, status);

            PRAGMA user_version = 2;

            COMMIT;
            """
        )

    @staticmethod
    def _event_values(event: SystemEvent) -> tuple[Any, ...]:
        """Convert an event into values suitable for SQLite insertion."""

        raw_fields_json = json.dumps(
            event.raw_fields,
            default=_json_default,
            ensure_ascii=False,
            separators=(",", ":"),
        )

        return (
            event.source,
            event.event_type,
            event.timestamp_us,
            event.message,
            event.priority,
            event.boot_id,
            event.hostname,
            event.pid,
            event.uid,
            event.gid,
            event.comm,
            event.exe,
            event.unit,
            event.journal_cursor,
            raw_fields_json,
        )

    def store_event(self, event: SystemEvent) -> bool:
        """
        Store one event.

        Returns True if inserted, or False if its journal cursor
        already exists.
        """

        return self.store_events([event]) == 1

    def store_events(self, events: Iterable[SystemEvent]) -> int:
        """
        Store multiple events in one atomic transaction.

        Returns the number of newly inserted events.

        Duplicate journal cursors are ignored. Any other failure
        rolls back the complete batch, including checkpoint changes.

        Events should be supplied in journal order.
        """

        # Prepare and serialize before opening the transaction.
        # A serialization error therefore cannot leave a partial batch.
        prepared = [
            (event, self._event_values(event))
            for event in events
        ]

        if not prepared:
            return 0

        inserted_count = 0
        last_by_source: dict[str, str] = {}

        with self._lock:
            connection = self._connection
            connection.execute("BEGIN IMMEDIATE")

            try:
                for event, values in prepared:
                    try:
                        connection.execute(
                            self._INSERT_EVENT,
                            values,
                        )

                    except sqlite3.IntegrityError:
                        # Only ignore a conflict if this exact journal
                        # cursor already exists for this event source.
                        if event.journal_cursor is None:
                            raise

                        existing = connection.execute(
                            """
                            SELECT 1
                            FROM events
                            WHERE source = ?
                              AND journal_cursor = ?
                            """,
                            (
                                event.source,
                                event.journal_cursor,
                            ),
                        ).fetchone()

                        if existing is None:
                            raise

                        continue

                    inserted_count += 1

                    if event.journal_cursor is not None:
                        last_by_source[event.source] = event.journal_cursor

                # Update each source checkpoint once, after all inserts.
                # It is committed atomically with the batch.
                if last_by_source:
                    now_us = time.time_ns() // 1000
                    connection.executemany(
                        """
                        INSERT INTO collector_state (
                            collector_name,
                            last_cursor,
                            updated_at_us
                        )
                        VALUES (?, ?, ?)

                        ON CONFLICT(collector_name)
                        DO UPDATE SET
                            last_cursor = excluded.last_cursor,
                            updated_at_us = excluded.updated_at_us
                        """,
                        [
                            (source, cursor, now_us)
                            for source, cursor in last_by_source.items()
                        ],
                    )

                connection.execute("COMMIT")
                return inserted_count

            except Exception:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise

    def get_last_cursor(self, collector_name: str) -> str | None:
        """Return the last committed cursor for a collector."""

        with self._lock:
            row = self._connection.execute(
                """
                SELECT last_cursor
                FROM collector_state
                WHERE collector_name = ?
                """,
                (collector_name,),
            ).fetchone()

            return row["last_cursor"] if row else None

    def get_event_count(self) -> int:
        """Return the total number of stored events."""

        with self._lock:
            row = self._connection.execute(
                "SELECT COUNT(*) AS count FROM events"
            ).fetchone()

            return row["count"]

    def get_event(self, event_id: int) -> dict[str, Any] | None:
        """Retrieve an event by its database ID."""

        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM events WHERE id = ?",
                (event_id,),
            ).fetchone()

            if row is None:
                return None

            event = dict(row)

            event["raw_fields"] = json.loads(
                event.pop("raw_fields_json"),
                object_hook=_json_object_hook,
            )

            return event

    def prune_events_before(self, cutoff_timestamp_us: int) -> int:
        """Delete events older than cutoff_timestamp_us and return count."""
        if cutoff_timestamp_us < 0:
            raise ValueError("cutoff_timestamp_us cannot be negative")

        with self._lock:
            connection = self._connection
            connection.execute("BEGIN IMMEDIATE")
            try:
                cursor = connection.execute(
                    "DELETE FROM events WHERE timestamp_us < ?",
                    (cutoff_timestamp_us,),
                )
                deleted = cursor.rowcount
                connection.execute("COMMIT")
                return deleted
            except Exception:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise

    def incremental_vacuum(self, pages: int = 200) -> None:
        """Reclaim up to `pages` free pages back to the OS."""
        if self.database_path == ":memory:":
            return
        with self._lock:
            self._connection.execute(f"PRAGMA incremental_vacuum({int(pages)})")

    def close(self) -> None:
        """Close the database connection."""

        with self._lock:
            self._connection.close()

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
