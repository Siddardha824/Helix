from __future__ import annotations

import logging
import math
import os
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from helix.ipc.protocol import get_socket_path


DEFAULT_SYSTEM_CONFIG = Path("/etc/helix/config.toml")
DEFAULT_LOG_LEVEL = "INFO"


def get_user_config_path(environ: Mapping[str, str] | None = None) -> Path:
    """Resolve ~/.config/helix/config.toml (respecting XDG_CONFIG_HOME)."""
    env = os.environ if environ is None else environ
    config_home = env.get("XDG_CONFIG_HOME", "").strip() or "~/.config"
    return Path(config_home).expanduser() / "helix" / "config.toml"


def _parse_bool(value: Any, key: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        raw = value.strip().lower()
        if raw in ("1", "true", "yes", "on"):
            return True
        if raw in ("0", "false", "no", "off"):
            return False
    raise ValueError(f"Invalid boolean for {key}: {value!r}")


def _parse_int(value: Any, key: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"Invalid integer for {key}: {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value.strip())
    raise ValueError(f"Invalid integer for {key}: {value!r}")


def _parse_float(value: Any, key: str) -> float:
    if isinstance(value, bool):
        raise ValueError(f"Invalid float for {key}: {value!r}")
    if isinstance(value, (int, float)):
        result = float(value)
    elif isinstance(value, str):
        result = float(value.strip())
    else:
        raise ValueError(f"Invalid float for {key}: {value!r}")
    if not math.isfinite(result):
        raise ValueError(f"{key} must be finite")
    return result


def _parse_string_tuple(value: Any, key: str) -> tuple[str, ...]:
    if isinstance(value, str):
        items = [part.strip() for part in value.split(",") if part.strip()]
        return tuple(items)
    if isinstance(value, (list, tuple)) and all(isinstance(x, str) for x in value):
        return tuple(item.strip() for item in value if item.strip())
    raise ValueError(f"Invalid string list for {key}: {value!r}")


def _deep_merge(base: dict[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, val in override.items():
        if isinstance(val, Mapping) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = val
    return merged


def _read_toml_file(path: Path) -> dict[str, Any]:
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Config file must contain a TOML table: {path}")
    return data


def _validate_log_level(raw: Any) -> str:
    if not isinstance(raw, str):
        raise ValueError(f"Invalid log_level: {raw!r}")
    level_name = raw.strip().upper()
    levels = logging.getLevelNamesMapping()
    if level_name not in levels or not isinstance(levels[level_name], int):
        raise ValueError(f"Invalid HELIX_LOG_LEVEL: {level_name!r}")
    return level_name


@dataclass(frozen=True, slots=True)
class HelixConfig:
    """Resolved runtime configuration for Helix."""

    log_level: str = DEFAULT_LOG_LEVEL
    database_path: Path = field(
        default_factory=lambda: Path("~/.local/share/helix/helix.db").expanduser()
    )
    retention_days: int | None = 30
    diagnostics_enabled: bool = True
    ignored_units: tuple[str, ...] = ()
    ipc_enabled: bool = True
    socket_path: Path | None = None
    daemon_notifications_enabled: bool = True
    daemon_notification_min_severity: int = 3
    daemon_notification_cooldown: float = 60.0
    config_files_loaded: tuple[Path, ...] = ()


def load_config(
    environ: Mapping[str, str] | None = None,
    config_paths: Sequence[Path] | None = None,
) -> HelixConfig:
    """
    Load Helix configuration with precedence:
      1. Built-in defaults
      2. System config (/etc/helix/config.toml)
      3. User config ($XDG_CONFIG_HOME/helix/config.toml)
      4. Explicit HELIX_CONFIG_PATH (replaces default config search if set)
      5. HELIX_* environment variables
    """
    env = os.environ if environ is None else environ

    if config_paths is not None:
        candidates = [Path(p).expanduser() for p in config_paths]
    elif env.get("HELIX_CONFIG_PATH", "").strip():
        candidates = [Path(env["HELIX_CONFIG_PATH"].strip()).expanduser()]
    else:
        candidates = [DEFAULT_SYSTEM_CONFIG, get_user_config_path(env)]

    merged: dict[str, Any] = {}
    loaded: list[Path] = []
    for path in candidates:
        if path.is_file():
            merged = _deep_merge(merged, _read_toml_file(path))
            loaded.append(path)

    daemon_cfg = merged.get("daemon", {})
    storage_cfg = merged.get("storage", {})
    diag_cfg = merged.get("diagnostics", {})
    ipc_cfg = merged.get("ipc", {})
    notify_cfg = merged.get("notifications", {})

    for name, section in (
        ("daemon", daemon_cfg),
        ("storage", storage_cfg),
        ("diagnostics", diag_cfg),
        ("ipc", ipc_cfg),
        ("notifications", notify_cfg),
    ):
        if not isinstance(section, Mapping):
            raise ValueError(f"Config section [{name}] must be a table")

    # Log level
    raw_level = env.get("HELIX_LOG_LEVEL", daemon_cfg.get("log_level", DEFAULT_LOG_LEVEL))
    log_level = _validate_log_level(raw_level)

    # Database path
    if env.get("HELIX_DATABASE_PATH", "").strip():
        database_path = Path(env["HELIX_DATABASE_PATH"].strip()).expanduser()
    elif storage_cfg.get("database_path"):
        database_path = Path(str(storage_cfg["database_path"]).strip()).expanduser()
    else:
        data_home = env.get("XDG_DATA_HOME", "").strip() or "~/.local/share"
        database_path = Path(data_home).expanduser() / "helix" / "helix.db"

    # Retention days (0 disables pruning)
    raw_retention = env.get("HELIX_RETENTION_DAYS", storage_cfg.get("retention_days", 30))
    days = _parse_int(raw_retention, "retention_days")
    if days < 0:
        raise ValueError("HELIX_RETENTION_DAYS cannot be negative")
    retention_days = None if days == 0 else days

    # Diagnostics
    diagnostics_enabled = _parse_bool(
        env.get("HELIX_DIAGNOSTICS_ENABLED", diag_cfg.get("enabled", True)),
        "HELIX_DIAGNOSTICS_ENABLED",
    )
    raw_ignored = env.get("HELIX_IGNORED_UNITS", diag_cfg.get("ignored_units", ()))
    ignored_units = _parse_string_tuple(raw_ignored, "diagnostics.ignored_units")

    # IPC
    ipc_enabled = _parse_bool(
        env.get("HELIX_IPC_ENABLED", ipc_cfg.get("enabled", True)),
        "HELIX_IPC_ENABLED",
    )
    socket_path: Path | None = None
    if ipc_enabled:
        if env.get("HELIX_SOCKET_PATH", "").strip():
            socket_path = Path(env["HELIX_SOCKET_PATH"].strip()).expanduser()
        elif ipc_cfg.get("socket_path"):
            socket_path = Path(str(ipc_cfg["socket_path"]).strip()).expanduser()
        else:
            socket_path = get_socket_path(env)

    # Daemon desktop notifications
    daemon_notifications_enabled = _parse_bool(
        env.get(
            "HELIX_DAEMON_NOTIFICATIONS_ENABLED",
            notify_cfg.get("enabled", True),
        ),
        "HELIX_DAEMON_NOTIFICATIONS_ENABLED",
    )
    min_severity = _parse_int(
        env.get(
            "HELIX_DAEMON_NOTIFICATION_MIN_SEVERITY",
            notify_cfg.get("min_severity", 3),
        ),
        "HELIX_DAEMON_NOTIFICATION_MIN_SEVERITY",
    )
    if not 0 <= min_severity <= 7:
        raise ValueError(
            "HELIX_DAEMON_NOTIFICATION_MIN_SEVERITY must be between 0 and 7"
        )
    cooldown = _parse_float(
        env.get(
            "HELIX_DAEMON_NOTIFICATION_COOLDOWN",
            notify_cfg.get("cooldown_seconds", 60.0),
        ),
        "HELIX_DAEMON_NOTIFICATION_COOLDOWN",
    )
    if cooldown < 0:
        raise ValueError(
            "HELIX_DAEMON_NOTIFICATION_COOLDOWN must be finite and non-negative"
        )

    return HelixConfig(
        log_level=log_level,
        database_path=database_path,
        retention_days=retention_days,
        diagnostics_enabled=diagnostics_enabled,
        ignored_units=ignored_units,
        ipc_enabled=ipc_enabled,
        socket_path=socket_path,
        daemon_notifications_enabled=daemon_notifications_enabled,
        daemon_notification_min_severity=min_severity,
        daemon_notification_cooldown=cooldown,
        config_files_loaded=tuple(loaded),
    )
