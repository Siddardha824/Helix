# Helix

Helix is an intelligent Linux system assistant.

Its goal is to monitor, understand, diagnose, and maintain Linux systems.

## Initial platform

- Arch Linux
- systemd
- Python 3.14+
- SQLite

## Phase 1

Build a reliable system event collection and storage foundation.

## Development

Activate the development environment:

    source .venv/bin/activate

Run tests:

    PYTHONPATH=src python -m unittest discover -s tests -v