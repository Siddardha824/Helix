from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from helix.storage.database import Database


VALID_ALERT_STATUSES = ("open", "acknowledged", "resolved")


@dataclass(frozen=True, slots=True)
class AlertMatch:
    """A problem detected by a diagnostic rule."""

    rule_id: str
    severity: int
    title: str
    summary: str
    timestamp_us: int
    unit: str | None = None
    sample_event_id: int | None = None

    def __post_init__(self) -> None:
        if not self.rule_id.strip():
            raise ValueError("rule_id cannot be empty")
        if not 0 <= self.severity <= 7:
            raise ValueError("severity must be between 0 and 7")
        if self.timestamp_us < 0:
            raise ValueError("timestamp_us cannot be negative")


class AlertStore:
    """Persistence and deduplication layer for Helix alerts."""

    def __init__(self, database: Database) -> None:
        self.database = database

    def record_alert(self, match: AlertMatch) -> tuple[int, bool]:
        """
        Insert a new alert or merge into an existing open alert for (rule_id, unit).

        Returns:
            (alert_id, is_new): is_new is True when a brand-new alert row was created,
            False when an existing open alert was updated.
        """
        with self.database._lock:
            conn = self.database._connection
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    """
                    SELECT id, severity, last_seen_us
                    FROM alerts
                    WHERE rule_id = ?
                      AND unit IS ?
                      AND status = 'open'
                    ORDER BY last_seen_us DESC
                    LIMIT 1
                    """,
                    (match.rule_id, match.unit),
                ).fetchone()

                if existing is not None:
                    alert_id = existing["id"]
                    new_severity = min(existing["severity"], match.severity)
                    new_last_seen = max(existing["last_seen_us"], match.timestamp_us)

                    conn.execute(
                        """
                        UPDATE alerts
                        SET severity = ?,
                            summary = ?,
                            last_seen_us = ?,
                            occurrence_count = occurrence_count + 1,
                            sample_event_id = COALESCE(?, sample_event_id)
                        WHERE id = ?
                        """,
                        (
                            new_severity,
                            match.summary,
                            new_last_seen,
                            match.sample_event_id,
                            alert_id,
                        ),
                    )
                    conn.execute("COMMIT")
                    return alert_id, False

                cursor = conn.execute(
                    """
                    INSERT INTO alerts (
                        rule_id,
                        severity,
                        title,
                        summary,
                        unit,
                        first_seen_us,
                        last_seen_us,
                        occurrence_count,
                        status,
                        sample_event_id
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, 1, 'open', ?)
                    """,
                    (
                        match.rule_id,
                        match.severity,
                        match.title,
                        match.summary,
                        match.unit,
                        match.timestamp_us,
                        match.timestamp_us,
                        match.sample_event_id,
                    ),
                )
                if cursor.lastrowid is None:
                    raise RuntimeError("SQLite did not return an alert ID")
                alert_id = int(cursor.lastrowid)
                conn.execute("COMMIT")
                return alert_id, True

            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def get_alert(self, alert_id: int) -> dict[str, Any] | None:
        """Retrieve a single alert by ID."""
        with self.database._lock:
            row = self.database._connection.execute(
                "SELECT * FROM alerts WHERE id = ?",
                (alert_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_alerts(
        self,
        status: str | None = None,
        max_severity: int | None = None,
        unit: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List alerts ordered by most recently seen."""
        if status is not None and status not in VALID_ALERT_STATUSES:
            raise ValueError(f"Invalid alert status: {status!r}")
        if max_severity is not None and (
            isinstance(max_severity, bool) or not 0 <= max_severity <= 7
        ):
            raise ValueError("max_severity must be between 0 and 7")
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")

        clauses: list[str] = []
        params: list[Any] = []

        if status is not None:
            clauses.append("status = ?")
            params.append(status)

        if max_severity is not None:
            clauses.append("severity <= ?")
            params.append(max_severity)

        if unit is not None:
            clauses.append("unit = ?")
            params.append(unit)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT *
            FROM alerts
            {where_sql}
            ORDER BY last_seen_us DESC, id DESC
            LIMIT ?
        """
        params.append(limit)

        with self.database._lock:
            rows = self.database._connection.execute(sql, params).fetchall()

        return [dict(row) for row in rows]

    def update_status(self, alert_id: int, status: str) -> bool:
        """Transition an alert to 'open', 'acknowledged', or 'resolved'."""
        if status not in VALID_ALERT_STATUSES:
            raise ValueError(f"Invalid alert status: {status!r}")

        with self.database._lock:
            conn = self.database._connection
            conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = conn.execute(
                    "UPDATE alerts SET status = ? WHERE id = ?",
                    (status, alert_id),
                )
                updated = cursor.rowcount > 0
                conn.execute("COMMIT")
                return updated
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def get_status_counts(self) -> dict[str, int]:
        """Return counts of alerts grouped by status."""
        with self.database._lock:
            rows = self.database._connection.execute(
                "SELECT status, COUNT(*) AS count FROM alerts GROUP BY status"
            ).fetchall()
        return {row["status"]: row["count"] for row in rows}