
from __future__ import annotations

import uuid

from datetime import datetime, timedelta, timezone
from threading import Event
from typing import Any, Callable, Mapping

from helix.core.events import SystemEvent


SYSTEM_SOURCE = "journald.system"
USER_SOURCE = "journald.user"

ProgressCallback = Callable[[int, int], None]


def _decode(value: Any) -> str | None:
    if value is None:
        return None

    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")

    if isinstance(value, uuid.UUID):
        return str(value)

    return str(value)


def _to_int(value: Any) -> int | None:
    if value is None:
        return None

    try:
        if isinstance(value, bytes):
            value = value.decode("ascii")

        return int(value)
    except (TypeError, ValueError, UnicodeDecodeError):
        return None


def _timestamp_to_us(value: Any) -> int:
    """Convert a journal realtime timestamp to Unix microseconds."""

    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.astimezone()

        value = value.astimezone(timezone.utc)
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        delta = value - epoch

        return (
            delta.days * 86_400_000_000
            + delta.seconds * 1_000_000
            + delta.microseconds
        )

    if isinstance(value, int) and not isinstance(value, bool):
        return value

    raise TypeError(
        f"Unsupported journal realtime timestamp: {type(value).__name__}"
    )


def _normalize_raw_value(value: Any) -> Any:
    """Convert journal values into types supported by our JSON storage."""

    if isinstance(value, datetime):
        return value.isoformat()

    if isinstance(value, timedelta):
        return {"seconds": value.total_seconds()}

    if isinstance(value, uuid.UUID):
        return str(value)

    if isinstance(value, bytes):
        return value

    if isinstance(value, Mapping):
        return {
            str(key): _normalize_raw_value(item)
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple)):
        return [_normalize_raw_value(item) for item in value]

    if value is None or isinstance(value, (str, int, float, bool)):
        return value

    return str(value)


def _normalize_raw_fields(entry: Mapping[str, Any]) -> dict[str, Any]:
    return {
        str(key): _normalize_raw_value(value)
        for key, value in entry.items()
    }


class JournalCollector:
    """Collect entries from one systemd journal scope."""

    def __init__(
        self,
        database: Any,
        scope: str,
        reader_factory: Callable[[int], Any] | None = None,
        wait_timeout: float = 1.0,
        batch_size: int = 500,
    ) -> None:
        if scope not in ("system", "user"):
            raise ValueError("scope must be either 'system' or 'user'")

        if wait_timeout <= 0:
            raise ValueError("wait_timeout must be positive")

        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")

        self.database = database
        self.scope = scope
        self.wait_timeout = wait_timeout
        self.batch_size = batch_size

        self.source = (
            SYSTEM_SOURCE if scope == "system" else USER_SOURCE
        )

        self.reader_factory = reader_factory or self._default_reader_factory

    @staticmethod
    def _default_reader_factory(flags: int) -> Any:
        from systemd import journal

        return journal.Reader(flags=flags)

    def _create_reader(self) -> Any:
        from systemd import journal

        flag = (
            journal.SYSTEM
            if self.scope == "system"
            else journal.CURRENT_USER
        )

        return self.reader_factory(flag)

    def _position_reader(self, reader: Any) -> dict[str, Any] | None:
        """Position the reader at the saved checkpoint."""

        saved_cursor = self.database.get_last_cursor(self.source)

        if saved_cursor is None:
            reader.seek_head()
            return None

        try:
            reader.seek_cursor(saved_cursor)
            entry = reader.get_next()
        except Exception:
            # The cursor may no longer exist after journal vacuuming.
            reader.seek_head()
            return None

        if not entry:
            return None

        # Avoid reprocessing the checkpoint entry if the reader
        # returns it rather than the following entry.
        if entry.get("__CURSOR") == saved_cursor:
            return None

        return entry

    def _entry_to_event(
        self,
        entry: Mapping[str, Any],
    ) -> SystemEvent:
        cursor = _decode(entry.get("__CURSOR"))
        timestamp = _timestamp_to_us(
            entry["__REALTIME_TIMESTAMP"]
        )

        message = _decode(entry.get("MESSAGE")) or ""
        priority = _to_int(entry.get("PRIORITY"))

        return SystemEvent(
            source=self.source,
            event_type="journal.entry",
            timestamp_us=timestamp,
            message=message,
            priority=priority,
            boot_id=_decode(entry.get("_BOOT_ID")),
            hostname=_decode(entry.get("_HOSTNAME")),
            pid=_to_int(entry.get("_PID")),
            uid=_to_int(entry.get("_UID")),
            gid=_to_int(entry.get("_GID")),
            comm=_decode(entry.get("_COMM")),
            exe=_decode(entry.get("_EXE")),
            unit=_decode(
                entry.get("_SYSTEMD_UNIT")
                or entry.get("UNIT")
            ),
            journal_cursor=cursor,
            raw_fields=_normalize_raw_fields(entry),
        )

    def _flush_batch(
        self,
        batch: list[SystemEvent],
        processed_count: int,
        inserted_count: int,
        progress_callback: ProgressCallback | None,
    ) -> tuple[int, int]:
        """Commit a batch and report progress."""

        if not batch:
            return processed_count, inserted_count

        batch_count = len(batch)
        inserted_count += self.database.store_events(batch)
        processed_count += batch_count
        batch.clear()

        if progress_callback is not None:
            progress_callback(processed_count, inserted_count)

        return processed_count, inserted_count

    def collect_once(
        self,
        reader: Any | None = None,
        progress_callback: ProgressCallback | None = None,
        max_entries: int | None = None,
    ) -> int:
        """
        Collect currently available entries in bounded batches.

        Args:
            reader: Optional journal reader, primarily for testing.
            progress_callback: Receives (processed_count, inserted_count).
            max_entries: Maximum number of journal entries to read.
                None means collect all currently available entries.

        Returns:
            Number of newly inserted events.
        """

        if max_entries is not None and max_entries < 1:
            raise ValueError("max_entries must be at least 1")

        if reader is None:
            reader = self._create_reader()

        batch: list[SystemEvent] = []
        processed_count = 0
        inserted_count = 0

        prefetched = self._position_reader(reader)

        if prefetched is not None:
            batch.append(self._entry_to_event(prefetched))
            processed_count += 1

        while max_entries is None or processed_count < max_entries:
            assert reader is not None
            entry = reader.get_next()

            if not entry:
                break

            batch.append(self._entry_to_event(entry))
            processed_count += 1

            if len(batch) >= self.batch_size:
                committed_count = len(batch)
                inserted_count += self.database.store_events(batch)
                batch.clear()

                if progress_callback is not None:
                    progress_callback(processed_count, inserted_count)

        if batch:
            inserted_count += self.database.store_events(batch)

            if progress_callback is not None:
                progress_callback(processed_count, inserted_count)

        return inserted_count

    def run_forever(
        self,
        stop_event: Event | None = None,
        progress_callback: ProgressCallback | None = None,
    ) -> None:
        """Collect historical entries and continuously monitor the journal."""

        if stop_event is None:
            stop_event = Event()

        reader = self._create_reader()
        batch: list[SystemEvent] = []

        processed_count = 0
        inserted_count = 0

        prefetched = self._position_reader(reader)

        if prefetched is not None:
            batch.append(self._entry_to_event(prefetched))

        while not stop_event.is_set():
            while not stop_event.is_set():
                entry = reader.get_next()

                if not entry:
                    break

                batch.append(self._entry_to_event(entry))

                if len(batch) >= self.batch_size:
                    processed_count, inserted_count = self._flush_batch(
                        batch,
                        processed_count,
                        inserted_count,
                        progress_callback,
                    )

            # Commit any remaining entries before waiting or stopping.
            processed_count, inserted_count = self._flush_batch(
                batch,
                processed_count,
                inserted_count,
                progress_callback,
            )

            if stop_event.is_set():
                break

            reader.wait(self.wait_timeout)
