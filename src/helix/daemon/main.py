
from __future__ import annotations

import logging
import math
import os
import sys
from collections.abc import Mapping
from pathlib import Path

from helix.daemon.supervisor import DaemonSupervisor
from helix.ipc.protocol import get_socket_path


DEFAULT_LOG_LEVEL = "INFO"


def get_database_path(
    environ: Mapping[str, str] | None = None,
) -> Path:
    """
    Resolve the database path.

    HELIX_DATABASE_PATH takes precedence. Otherwise, use
    $XDG_DATA_HOME/helix/helix.db, defaulting to
    ~/.local/share/helix/helix.db.
    """

    env = os.environ if environ is None else environ

    configured_path = env.get("HELIX_DATABASE_PATH")

    if configured_path:
        return Path(configured_path).expanduser()

    data_home = Path(
        env.get(
            "XDG_DATA_HOME",
            "~/.local/share",
        )
    ).expanduser()

    return data_home / "helix" / "helix.db"

def get_retention_days(
    environ: Mapping[str, str] | None = None,
) -> int | None:
    """Resolve log retention window in days (0 disables pruning)."""
    env = os.environ if environ is None else environ
    raw = env.get("HELIX_RETENTION_DAYS", "30").strip()
    days = int(raw)
    if days < 0:
        raise ValueError("HELIX_RETENTION_DAYS cannot be negative")
    return None if days == 0 else days

def _parse_bool_env(
    env: Mapping[str, str],
    key: str,
    default: str = "true",
) -> bool:
    raw = env.get(key, default).strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"Invalid {key}: {raw!r}")


def get_diagnostics_enabled(
    environ: Mapping[str, str] | None = None,
) -> bool:
    env = os.environ if environ is None else environ
    return _parse_bool_env(env, "HELIX_DIAGNOSTICS_ENABLED", "true")


def get_ipc_enabled(
    environ: Mapping[str, str] | None = None,
) -> bool:
    env = os.environ if environ is None else environ
    return _parse_bool_env(env, "HELIX_IPC_ENABLED", "true")


def get_daemon_notifications_enabled(
    environ: Mapping[str, str] | None = None,
) -> bool:
    env = os.environ if environ is None else environ
    return _parse_bool_env(env, "HELIX_DAEMON_NOTIFICATIONS_ENABLED", "true")


def get_daemon_notification_min_severity(
    environ: Mapping[str, str] | None = None,
) -> int:
    env = os.environ if environ is None else environ
    raw = env.get("HELIX_DAEMON_NOTIFICATION_MIN_SEVERITY", "3").strip()
    severity = int(raw)
    if not 0 <= severity <= 7:
        raise ValueError(
            "HELIX_DAEMON_NOTIFICATION_MIN_SEVERITY must be between 0 and 7"
        )
    return severity


def get_daemon_notification_cooldown(
    environ: Mapping[str, str] | None = None,
) -> float:
    env = os.environ if environ is None else environ
    raw = env.get("HELIX_DAEMON_NOTIFICATION_COOLDOWN", "60").strip()
    cooldown = float(raw)
    if not math.isfinite(cooldown) or cooldown < 0:
        raise ValueError(
            "HELIX_DAEMON_NOTIFICATION_COOLDOWN must be finite and non-negative"
        )
    return cooldown

def configure_logging(
    environ: Mapping[str, str] | None = None,
) -> None:
    """Configure standard error logging for the daemon."""

    env = os.environ if environ is None else environ

    level_name = env.get(
        "HELIX_LOG_LEVEL",
        DEFAULT_LOG_LEVEL,
    ).strip().upper()

    available_levels = logging.getLevelNamesMapping()

    if level_name not in available_levels:
        raise ValueError(
            f"Invalid HELIX_LOG_LEVEL: {level_name!r}"
        )

    level = available_levels[level_name]

    if not isinstance(level, int):
        raise ValueError(
            f"Invalid HELIX_LOG_LEVEL: {level_name!r}"
        )

    logging.basicConfig(
        level=level,
        format=(
            "%(asctime)s "
            "[%(levelname)s] "
            "%(name)s: %(message)s"
        ),
        stream=sys.stderr,
        force=True,
    )

def main() -> int:
    """
    Initialize and run the Helix daemon.

    Exit codes:
        0: Daemon stopped normally.
        1: Runtime or startup failure.
        2: Invalid configuration.
    """

    try:
        configure_logging()
        database_path = get_database_path()
        retention_days = get_retention_days()
        enable_diagnostics = get_diagnostics_enabled()
        enable_ipc = get_ipc_enabled()
        socket_path = get_socket_path() if enable_ipc else None
        enable_daemon_notifications = get_daemon_notifications_enabled()
        daemon_notification_min_severity = (
            get_daemon_notification_min_severity()
        )
        daemon_notification_cooldown = get_daemon_notification_cooldown()

    except ValueError as exc:
        print(
            f"Helix configuration error: {exc}",
            file=sys.stderr,
        )
        return 2

    logger = logging.getLogger("helix")

    try:
        if str(database_path) != ":memory:":
            database_path.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

        logger.info(
            "Using database: %s",
            database_path,
        )

        supervisor = DaemonSupervisor(
            database_path=database_path,
            logger=logger,
            retention_days=retention_days,
            enable_diagnostics=enable_diagnostics,
            socket_path=socket_path,
            enable_ipc=enable_ipc,
            enable_daemon_notifications=enable_daemon_notifications,
            daemon_notification_min_severity=daemon_notification_min_severity,
            daemon_notification_cooldown=daemon_notification_cooldown,
        )

        supervisor.run()

        return 0

    except Exception:
        logger.exception("Helix daemon failed")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
