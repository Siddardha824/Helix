from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(slots=True)
class SystemEvent:
    """
    Normalized representation of an event observed on a Linux system.

    All timestamps are Unix timestamps in microseconds (UTC).
    Journal priority follows the syslog convention:
        0 = Emergency
        1 = Alert
        2 = Critical
        3 = Error
        4 = Warning
        5 = Notice
        6 = Informational
        7 = Debug
    """

    source: str
    event_type: str
    timestamp_us: int
    message: str

    priority: int | None = None

    boot_id: str | None = None
    hostname: str | None = None

    pid: int | None = None
    uid: int | None = None
    gid: int | None = None

    comm: str | None = None
    exe: str | None = None
    unit: str | None = None

    journal_cursor: str | None = None

    raw_fields: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.source.strip():
            raise ValueError("Event source cannot be empty")

        if not self.event_type.strip():
            raise ValueError("Event type cannot be empty")

        if not isinstance(self.timestamp_us, int) or isinstance(
            self.timestamp_us, bool
        ):
            raise TypeError("timestamp_us must be an integer")

        if self.timestamp_us < 0:
            raise ValueError("timestamp_us cannot be negative")

        if not isinstance(self.message, str):
            raise TypeError("message must be a string")

        if self.priority is not None:
            if not isinstance(self.priority, int) or isinstance(
                self.priority, bool
            ):
                raise TypeError("priority must be an integer")

            if not 0 <= self.priority <= 7:
                raise ValueError("priority must be between 0 and 7")

        for field_name in ("pid", "uid", "gid"):
            value = getattr(self, field_name)

            if value is not None:
                if not isinstance(value, int) or isinstance(value, bool):
                    raise TypeError(f"{field_name} must be an integer")

                if value < 0:
                    raise ValueError(f"{field_name} cannot be negative")

        if not isinstance(self.raw_fields, Mapping):
            raise TypeError("raw_fields must be a mapping")

        # Make a shallow copy so the event doesn't retain the caller's
        # original dictionary.
        object.__setattr__(self, "raw_fields", dict(self.raw_fields))