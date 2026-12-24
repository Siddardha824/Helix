from __future__ import annotations

import logging
import time
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from threading import Event, Lock, Thread
from typing import Any

from helix.diagnostics.rules import DiagnosticRule, default_rules, normalize_unit
from helix.storage.alerts import AlertMatch, AlertStore
from helix.storage.database import Database


DIAGNOSTICS_CHECKPOINT_NAME = "diagnostics.engine"
DIAGNOSTICS_MIN_TIMESTAMP_KEY = "diagnostics.min_timestamp_us"

_UPSERT_STATE_SQL = """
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
"""

# Callback invoked when a brand-new alert is created: (alert_id, match)
AlertCallback = Callable[[int, AlertMatch], None]


class DiagnosticsEngine:
    """Evaluate events against diagnostic rules and record alerts."""

    def __init__(
        self,
        alert_store: AlertStore,
        rules: Sequence[DiagnosticRule] | None = None,
        on_new_alert: AlertCallback | None = None,
        ignored_units: Collection[str] = (),
        logger: logging.Logger | None = None,
    ) -> None:
        self.alert_store = alert_store
        self.rules = list(rules) if rules is not None else default_rules()
        self.on_new_alert = on_new_alert
        self.ignored_units = frozenset(
            normalized
            for unit in ignored_units
            if (normalized := normalize_unit(unit))
        )
        self.logger = logger or logging.getLogger(__name__)

    def process_event(self, event: Mapping[str, Any]) -> int | None:
        """
        Run an event through the rule pipeline.

        Returns the alert_id if a rule matched, otherwise None.
        """
        if self.ignored_units:
            unit = normalize_unit(event.get("unit"))
            if unit in self.ignored_units:
                return None

        for rule in self.rules:
            match = rule.evaluate(event)
            if match is None:
                continue

            alert_id, is_new = self.alert_store.record_alert(match)

            if is_new:
                self.logger.warning(
                    "New alert #%d [%s] (sev=%d): %s",
                    alert_id,
                    match.rule_id,
                    match.severity,
                    match.title,
                )
                if self.on_new_alert is not None:
                    try:
                        self.on_new_alert(alert_id, match)
                    except Exception:
                        self.logger.exception(
                            "on_new_alert callback failed for alert #%d",
                            alert_id,
                        )

            return alert_id

        return None

    def process_events(self, events: Iterable[Mapping[str, Any]]) -> int:
        """Evaluate multiple events in order and return number of matches."""
        matched = 0
        for event in events:
            if self.process_event(event) is not None:
                matched += 1
        return matched


class DiagnosticsWorker:
    """
    Background worker that continuously analyzes newly stored events.

    Tracks its last processed event ID in `collector_state` under
    `diagnostics.engine` so restarts never re-alert on old logs.
    """

    def __init__(
        self,
        database: Database,
        engine: DiagnosticsEngine | None = None,
        poll_interval: float = 2.0,
        batch_size: int = 500,
        start_from_latest: bool = True,
        logger: logging.Logger | None = None,
    ) -> None:
        if poll_interval <= 0:
            raise ValueError("poll_interval must be positive")
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")

        self.database = database
        self.logger = logger or logging.getLogger(__name__)
        self.engine = engine or DiagnosticsEngine(
            alert_store=AlertStore(database),
            logger=self.logger,
        )
        self.poll_interval = poll_interval
        self.batch_size = batch_size
        self.start_from_latest = start_from_latest
        self._min_timestamp_us: int | None = None

        self._stop_event = Event()
        self._lock = Lock()
        self._thread: Thread | None = None

    def _get_checkpoint_id(self) -> int:
        saved = self.database.get_last_cursor(DIAGNOSTICS_CHECKPOINT_NAME)
        if saved is not None:
            if self._min_timestamp_us is None and self.start_from_latest:
                saved_min_ts = self.database.get_last_cursor(
                    DIAGNOSTICS_MIN_TIMESTAMP_KEY
                )
                if saved_min_ts is not None:
                    self._min_timestamp_us = int(saved_min_ts)
            return int(saved)

        if not self.start_from_latest:
            return 0

        # On first run, skip both existing rows and historical backfill events
        # whose timestamps predate this daemon startup. Persist the cutoff so
        # restarts during initial backfill continue skipping historical rows.
        now_us = time.time_ns() // 1000
        self._min_timestamp_us = now_us

        with self.database._lock:
            conn = self.database._connection
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT COALESCE(MAX(id), 0) AS max_id FROM events"
                ).fetchone()
                latest_id = int(row["max_id"])
                conn.executemany(
                    _UPSERT_STATE_SQL,
                    [
                        (DIAGNOSTICS_CHECKPOINT_NAME, str(latest_id), now_us),
                        (
                            DIAGNOSTICS_MIN_TIMESTAMP_KEY,
                            str(self._min_timestamp_us),
                            now_us,
                        ),
                    ],
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        return latest_id

    def _save_checkpoint_id(self, event_id: int) -> None:
        with self.database._lock:
            conn = self.database._connection
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    _UPSERT_STATE_SQL,
                    (
                        DIAGNOSTICS_CHECKPOINT_NAME,
                        str(event_id),
                        time.time_ns() // 1000,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def process_once(self) -> int:
        """Analyze up to `batch_size` newly stored events and update checkpoint."""
        last_id = self._get_checkpoint_id()

        with self.database._lock:
            conn = self.database._connection
            if self._min_timestamp_us is not None:
                bounds = conn.execute(
                    """
                    SELECT COUNT(*) AS count, MAX(id) AS max_id
                    FROM (
                        SELECT id
                        FROM events
                        WHERE id > ?
                        ORDER BY id ASC
                        LIMIT ?
                    )
                    """,
                    (last_id, self.batch_size),
                ).fetchone()
                scanned = int(bounds["count"])
                if scanned == 0:
                    return 0
                new_last_id = int(bounds["max_id"])
                rows = conn.execute(
                    """
                    SELECT id, source, event_type, timestamp_us, message,
                           priority, boot_id, hostname, pid, uid, gid,
                           comm, exe, unit
                    FROM events
                    WHERE id > ? AND id <= ? AND timestamp_us >= ?
                    ORDER BY id ASC
                    """,
                    (last_id, new_last_id, self._min_timestamp_us),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, source, event_type, timestamp_us, message,
                           priority, boot_id, hostname, pid, uid, gid,
                           comm, exe, unit
                    FROM events
                    WHERE id > ?
                    ORDER BY id ASC
                    LIMIT ?
                    """,
                    (last_id, self.batch_size),
                ).fetchall()
                scanned = len(rows)
                if scanned == 0:
                    return 0
                new_last_id = int(rows[-1]["id"])

        if rows:
            self.engine.process_events(dict(row) for row in rows)

        self._save_checkpoint_id(new_last_id)
        return scanned


    def start(self) -> None:
        with self._lock:
            if self._thread is not None:
                raise RuntimeError("DiagnosticsWorker already started")
            if self._stop_event.is_set():
                raise RuntimeError("DiagnosticsWorker cannot start after shutdown")

            self._thread = Thread(
                target=self._run,
                name="helix-diagnostics",
                daemon=False,
            )
            self._thread.start()

    def _run(self) -> None:
        self.logger.info(
            "Diagnostics worker started (poll_interval=%.1fs)",
            self.poll_interval,
        )

        while not self._stop_event.is_set():
            try:
                processed = self.process_once()
                # If we hit a full batch, drain immediately without sleeping.
                if processed >= self.batch_size:
                    continue
            except Exception:
                self.logger.exception("Diagnostics processing failed")

            if self._stop_event.wait(self.poll_interval):
                break

        self.logger.info("Diagnostics worker stopped")

    def stop(self, timeout: float | None = None) -> bool:
        if timeout is not None and timeout < 0:
            raise ValueError("timeout cannot be negative")

        self._stop_event.set()

        with self._lock:
            thread = self._thread

        if thread is None:
            return True

        thread.join(timeout=timeout)
        return not thread.is_alive()