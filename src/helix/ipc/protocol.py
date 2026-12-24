from __future__ import annotations

import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from helix.storage.database import _json_default, _json_object_hook


MAX_MESSAGE_BYTES = 16 * 1024 * 1024  # 16 MiB safety limit per line


def get_socket_path(
    environ: Mapping[str, str] | None = None,
) -> Path:
    """
    Resolve the Unix domain socket path for Helix IPC.

    Precedence:
      1. HELIX_SOCKET_PATH
      2. $XDG_RUNTIME_DIR/helix/helix.sock
      3. /tmp/helix-<uid>/helix.sock
    """
    env = os.environ if environ is None else environ

    configured = env.get("HELIX_SOCKET_PATH", "").strip()
    if configured:
        return Path(configured).expanduser()

    runtime_dir = env.get("XDG_RUNTIME_DIR", "").strip()
    if runtime_dir:
        return Path(runtime_dir).expanduser() / "helix" / "helix.sock"

    return Path(f"/tmp/helix-{os.getuid()}") / "helix.sock"


def encode_message(payload: Mapping[str, Any]) -> bytes:
    """Serialize a dictionary as a single NDJSON line (bytes-safe)."""
    raw = json.dumps(
        payload,
        default=_json_default,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    )
    encoded = (raw + "\n").encode("utf-8")
    if len(encoded) > MAX_MESSAGE_BYTES:
        raise ValueError("IPC message exceeds maximum allowed size")
    return encoded


def decode_message(line: bytes) -> dict[str, Any]:
    """Parse a single NDJSON line into a dictionary (restoring bytes)."""
    if len(line) > MAX_MESSAGE_BYTES:
        raise ValueError("IPC message exceeds maximum allowed size")

    data = json.loads(
        line.decode("utf-8"),
        object_hook=_json_object_hook,
    )
    if not isinstance(data, dict):
        raise ValueError("IPC message must be a JSON object")

    return data
