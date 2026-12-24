# Helix

Helix is an independent native Linux system assistant.

Its goal is to monitor, understand, diagnose, and maintain Linux systems — using Python standard library and native OS packages (`python-systemd`, optional `pyside6` and `libnotify`), with no `pip` or virtual environment required.

## Platform

- Arch Linux
- systemd
- Python 3.14+
- SQLite (WAL + FTS5)

## Current Status

- **Phases 1–4**: Complete — journald ingestion, SQLite WAL/FTS5 storage with retention, rule-based diagnostics, Unix socket IPC, and desktop notifications.
- **Phase 4.5**: Complete — unified TOML config (`/etc/helix/config.toml` + `~/.config/helix/config.toml` + `HELIX_*` overrides), native `bin/helixd` launcher, `Makefile` installer, clean user & hardened system systemd units, read-only DB mode, and dashboard/context query helpers.

## Development & Installation

Run tests directly with system Python:

    make test

Run daemon from checkout:

    ./bin/helixd

Install as a standalone Linux app (defaults to `/usr` and `/etc/helix`):

    sudo make install
    systemctl --user enable --now helix.service

Or run as a hardened system daemon:

    sudo systemd-sysusers
    sudo systemd-tmpfiles --create
    sudo systemctl enable --now helix.service

Remove installed files (preserves `/etc/helix/config.toml`):

    sudo make uninstall
