from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from helix.storage.database import Database, _json_object_hook


def _sanitize_fts_query(raw: str) -> str:
    """Wrap whitespace-separated tokens in quotes so punctuation is safe."""
    tokens = raw.strip().split()
    if not tokens:
        return ""
    escaped = [f'"{tok.replace(chr(34), chr(34) * 2)}"' for tok in tokens]
    return " ".join(escaped)


@dataclass(frozen=True, slots=True)
class EventFilter:
    """Filter criteria for querying stored system events."""

    sources: tuple[str, ...] | None = None
    priorities: tuple[int, ...] | None = None
    max_priority: int | None = None
    units: tuple[str, ...] | None = None
    exclude_units: tuple[str, ...] | None = None
    boot_id: str | None = None
    start_us: int | None = None
    end_us: int | None = None
    search_text: str | None = None


class EventQueryService:
    """Read-only query and aggregation interface over Helix's Database."""

    def __init__(self, database: Database) -> None:
        self.database = database

    _BASE_COLUMNS = (
        "e.id, e.source, e.event_type, e.timestamp_us, e.message, "
        "e.priority, e.boot_id, e.hostname, e.pid, e.uid, e.gid, "
        "e.comm, e.exe, e.unit, e.journal_cursor"
    )

    @staticmethod
    def _deserialize_row(
        row: Any,
        include_raw_fields: bool = True,
    ) -> dict[str, Any]:
        event = dict(row)
        if include_raw_fields:
            event["raw_fields"] = json.loads(
                event.pop("raw_fields_json"),
                object_hook=_json_object_hook,
            )
        return event

    def query_events(
        self,
        filters: EventFilter | None = None,
        limit: int = 100,
        before_id: int | None = None,
        after_id: int | None = None,
        include_raw_fields: bool = True,
    ) -> list[dict[str, Any]]:
        """
        Query events with keyset pagination, ordered newest-first (id DESC).

        Args:
            filters: Optional EventFilter criteria.
            limit: Maximum number of rows to return (1..5000).
            before_id: Return events with id < before_id (scroll older).
            after_id: Return events with id > after_id (tail newer).
            include_raw_fields: When False, skip reading/parsing raw_fields_json.
        """
        if not 1 <= limit <= 5000:
            raise ValueError("limit must be between 1 and 5000")

        f = filters or EventFilter()
        clauses: list[str] = []
        params: list[Any] = []
        from_clause = "FROM events e"

        if f.search_text and f.search_text.strip():
            sanitized = _sanitize_fts_query(f.search_text)
            if sanitized:
                from_clause = (
                    "FROM events e "
                    "JOIN events_fts fts ON fts.rowid = e.id"
                )
                clauses.append("events_fts MATCH ?")
                params.append(sanitized)

        if f.sources:
            placeholders = ",".join("?" for _ in f.sources)
            clauses.append(f"e.source IN ({placeholders})")
            params.extend(f.sources)

        if f.priorities:
            placeholders = ",".join("?" for _ in f.priorities)
            clauses.append(f"e.priority IN ({placeholders})")
            params.extend(f.priorities)

        if f.max_priority is not None:
            clauses.append("e.priority IS NOT NULL AND e.priority <= ?")
            params.append(f.max_priority)

        if f.units:
            placeholders = ",".join("?" for _ in f.units)
            clauses.append(f"e.unit IN ({placeholders})")
            params.extend(f.units)

        if f.exclude_units:
            placeholders = ",".join("?" for _ in f.exclude_units)
            clauses.append(f"(e.unit IS NULL OR e.unit NOT IN ({placeholders}))")
            params.extend(f.exclude_units)

        if f.boot_id is not None:
            clauses.append("e.boot_id = ?")
            params.append(f.boot_id)

        if f.start_us is not None:
            clauses.append("e.timestamp_us >= ?")
            params.append(f.start_us)

        if f.end_us is not None:
            clauses.append("e.timestamp_us <= ?")
            params.append(f.end_us)

        if before_id is not None:
            clauses.append("e.id < ?")
            params.append(before_id)

        if after_id is not None:
            clauses.append("e.id > ?")
            params.append(after_id)

        select_cols = (
            f"{self._BASE_COLUMNS}, e.raw_fields_json"
            if include_raw_fields
            else self._BASE_COLUMNS
        )
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT {select_cols}
            {from_clause}
            {where_sql}
            ORDER BY e.id DESC
            LIMIT ?
        """
        params.append(limit)

        with self.database._lock:
            rows = self.database._connection.execute(sql, params).fetchall()

        return [
            self._deserialize_row(row, include_raw_fields=include_raw_fields)
            for row in rows
        ]

    def get_distinct_units(self, limit: int = 200) -> list[str]:
        """Return distinct non-null systemd units ordered alphabetically."""
        if not 1 <= limit <= 5000:
            raise ValueError("limit must be between 1 and 5000")
        with self.database._lock:
            rows = self.database._connection.execute(
                """
                SELECT DISTINCT unit
                FROM events
                WHERE unit IS NOT NULL AND unit != ''
                ORDER BY unit ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [row["unit"] for row in rows]

    def get_distinct_boots(self, limit: int = 50) -> list[str]:
        """Return distinct boot IDs ordered by most recent event."""
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self.database._lock:
            rows = self.database._connection.execute(
                """
                SELECT boot_id
                FROM events
                WHERE boot_id IS NOT NULL
                GROUP BY boot_id
                ORDER BY MAX(timestamp_us) DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [row["boot_id"] for row in rows]

    def get_priority_counts(
        self,
        start_us: int | None = None,
        end_us: int | None = None,
    ) -> dict[int, int]:
        """Return a mapping of syslog priority -> event count."""
        clauses = ["priority IS NOT NULL"]
        params: list[Any] = []

        if start_us is not None:
            clauses.append("timestamp_us >= ?")
            params.append(start_us)

        if end_us is not None:
            clauses.append("timestamp_us <= ?")
            params.append(end_us)

        sql = f"""
            SELECT priority, COUNT(*) AS count
            FROM events
            WHERE {' AND '.join(clauses)}
            GROUP BY priority
            ORDER BY priority ASC
        """
        with self.database._lock:
            rows = self.database._connection.execute(sql, params).fetchall()

        return {row["priority"]: row["count"] for row in rows}

    def get_top_error_units(
        self,
        max_priority: int = 3,
        start_us: int | None = None,
        limit: int = 10,
    ) -> list[tuple[str, int]]:
        """Return top units by high-severity event count."""
        if not 0 <= max_priority <= 7:
            raise ValueError("max_priority must be between 0 and 7")
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        clauses = [
            "unit IS NOT NULL",
            "priority IS NOT NULL",
            "priority <= ?",
        ]
        params: list[Any] = [max_priority]

        if start_us is not None:
            clauses.append("timestamp_us >= ?")
            params.append(start_us)

        sql = f"""
            SELECT unit, COUNT(*) AS count
            FROM events
            WHERE {' AND '.join(clauses)}
            GROUP BY unit
            ORDER BY count DESC, unit ASC
            LIMIT ?
        """
        params.append(limit)

        with self.database._lock:
            rows = self.database._connection.execute(sql, params).fetchall()

        return [(row["unit"], row["count"]) for row in rows]

    def get_event_rate_buckets(
        self,
        start_us: int,
        end_us: int,
        bucket_size_us: int = 3_600_000_000,
        max_priority: int | None = None,
    ) -> list[tuple[int, int]]:
        """Return (bucket_start_us, count) pairs for timeline/sparkline charts."""
        if bucket_size_us <= 0:
            raise ValueError("bucket_size_us must be positive")
        if max_priority is not None and not 0 <= max_priority <= 7:
            raise ValueError("max_priority must be between 0 and 7")

        clauses = ["timestamp_us >= ?", "timestamp_us <= ?"]
        params: list[Any] = [start_us, end_us]

        if max_priority is not None:
            clauses.append("priority IS NOT NULL AND priority <= ?")
            params.append(max_priority)

        sql = f"""
            SELECT
                (timestamp_us / ?) * ? AS bucket_us,
                COUNT(*) AS count
            FROM events
            WHERE {' AND '.join(clauses)}
            GROUP BY bucket_us
            ORDER BY bucket_us ASC
        """
        with self.database._lock:
            rows = self.database._connection.execute(
                sql, [bucket_size_us, bucket_size_us, *params]
            ).fetchall()

        return [(row["bucket_us"], row["count"]) for row in rows]

    def get_storage_stats(self) -> dict[str, Any]:
        """Return DB size, event time bounds, and collector checkpoints."""
        with self.database._lock:
            bounds = self.database._connection.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    MIN(timestamp_us) AS oldest_us,
                    MAX(timestamp_us) AS newest_us
                FROM events
                """
            ).fetchone()

            checkpoints = self.database._connection.execute(
                "SELECT collector_name, last_cursor, updated_at_us FROM collector_state"
            ).fetchall()

        size_bytes = 0
        if self.database.database_path != ":memory:":
            db_path = Path(self.database.database_path)
            for candidate in (
                db_path,
                Path(f"{db_path}-wal"),
                Path(f"{db_path}-shm"),
            ):
                if candidate.exists():
                    size_bytes += candidate.stat().st_size

        collectors: list[dict[str, Any]] = []
        internal_state: list[dict[str, Any]] = []
        for row in checkpoints:
            entry = dict(row)
            if str(entry["collector_name"]).startswith("diagnostics."):
                internal_state.append(entry)
            else:
                collectors.append(entry)

        return {
            "total_events": bounds["total_events"],
            "oldest_us": bounds["oldest_us"],
            "newest_us": bounds["newest_us"],
            "size_bytes": size_bytes,
            "collectors": collectors,
            "internal_state": internal_state,
        }

    def get_event_context(
        self,
        event_id: int,
        window_seconds: int = 30,
        limit: int = 200,
        include_raw_fields: bool = False,
    ) -> dict[str, Any] | None:
        """
        Return an event and surrounding logs within ±window_seconds.

        Events are ordered chronologically (timestamp_us ASC, id ASC).
        """
        if window_seconds < 0:
            raise ValueError("window_seconds cannot be negative")
        if not 1 <= limit <= 2000:
            raise ValueError("limit must be between 1 and 2000")

        select_cols = (
            f"{self._BASE_COLUMNS}, e.raw_fields_json"
            if include_raw_fields
            else self._BASE_COLUMNS
        )
        window_us = window_seconds * 1_000_000

        with self.database._lock:
            anchor_row = self.database._connection.execute(
                f"SELECT {select_cols} FROM events e WHERE e.id = ?",
                (event_id,),
            ).fetchone()
            if anchor_row is None:
                return None

            anchor_ts = int(anchor_row["timestamp_us"])
            rows = self.database._connection.execute(
                f"""
                SELECT {select_cols}
                FROM events e
                WHERE e.timestamp_us >= ? AND e.timestamp_us <= ?
                ORDER BY e.timestamp_us ASC, e.id ASC
                LIMIT ?
                """,
                (max(0, anchor_ts - window_us), anchor_ts + window_us, limit),
            ).fetchall()

        return {
            "anchor": self._deserialize_row(
                anchor_row, include_raw_fields=include_raw_fields
            ),
            "window_seconds": window_seconds,
            "events": [
                self._deserialize_row(row, include_raw_fields=include_raw_fields)
                for row in rows
            ],
        }

    def get_dashboard_summary(
        self,
        window_hours: int = 24,
        now_us: int | None = None,
        max_error_priority: int = 3,
        top_units_limit: int = 10,
    ) -> dict[str, Any]:
        """Return aggregated dashboard metrics over the trailing window_hours."""
        if window_hours < 1:
            raise ValueError("window_hours must be at least 1")
        if not 0 <= max_error_priority <= 7:
            raise ValueError("max_error_priority must be between 0 and 7")
        if not 1 <= top_units_limit <= 100:
            raise ValueError("top_units_limit must be between 1 and 100")

        end_us = time.time_ns() // 1000 if now_us is None else now_us
        start_us = max(0, end_us - window_hours * 3_600_000_000)
        hour_us = 3_600_000_000

        priority_counts = self.get_priority_counts(start_us=start_us, end_us=end_us)
        top_error_units = self.get_top_error_units(
            max_priority=max_error_priority,
            start_us=start_us,
            limit=top_units_limit,
        )
        hourly_total = self.get_event_rate_buckets(
            start_us=start_us,
            end_us=end_us,
            bucket_size_us=hour_us,
        )
        hourly_errors = self.get_event_rate_buckets(
            start_us=start_us,
            end_us=end_us,
            bucket_size_us=hour_us,
            max_priority=max_error_priority,
        )
        return {
            "window_hours": window_hours,
            "start_us": start_us,
            "end_us": end_us,
            "total_events": sum(priority_counts.values()),
            "priority_counts": priority_counts,
            "top_error_units": [
                {"unit": unit, "count": count} for unit, count in top_error_units
            ],
            "hourly_total_buckets": [
                {"bucket_us": ts, "count": count} for ts, count in hourly_total
            ],
            "hourly_error_buckets": [
                {"bucket_us": ts, "count": count} for ts, count in hourly_errors
            ],
            "storage": self.get_storage_stats(),
        }