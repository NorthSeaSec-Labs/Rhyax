"""Persistent enforcement daemon management (strict is the default).

``rhyax block`` starts a resident local daemon; the wrapper launcher routes the CLI
through it; ``rhyax status`` reads its live counters; ``rhyax unblock`` stops it.
The daemon itself is ``rhyax enforce-daemon`` — a fixed-port enforcing proxy with
strict mode on, writing its state to the user config directory.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

DAEMON_DIR = Path.home() / ".config" / "rhyax" / "daemon"
SYSTEM_DIR = Path("/etc/rhyax/daemon")
DEFAULT_PORT = 54321


def daemon_paths() -> dict[str, Path]:
    return {
        "pid": DAEMON_DIR / "daemon.pid",
        "port": DAEMON_DIR / "daemon.port",
        "state": DAEMON_DIR / "state.json",
        "flows": DAEMON_DIR / "flows.jsonl",
        "log": DAEMON_DIR / "daemon.log",
        "ca": DAEMON_DIR / "ca",
        "manifest": DAEMON_DIR / "install-manifest.json",
        "chain": DAEMON_DIR / "chain.jsonl",
    }


def system_paths() -> dict[str, Path]:
    """Privileged daemon state (root-owned; tier 2)."""
    return {
        "pid": SYSTEM_DIR / "daemon.pid",
        "port": SYSTEM_DIR / "daemon.port",
        "state": SYSTEM_DIR / "state.json",
        "flows": SYSTEM_DIR / "flows.jsonl",
        "log": SYSTEM_DIR / "daemon.log",
        "ca": SYSTEM_DIR / "ca",
        "manifest": SYSTEM_DIR / "install-manifest.json",
        "chain": SYSTEM_DIR / "chain.jsonl",
    }


def is_running(paths: dict[str, Path] | None = None) -> bool:
    paths = paths or daemon_paths()
    try:
        pid = int(paths["pid"].read_text().strip())
    except (OSError, ValueError):
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def current_port(paths: dict[str, Path] | None = None) -> int | None:
    paths = paths or daemon_paths()
    try:
        return int(paths["port"].read_text().strip())
    except (OSError, ValueError):
        return None


def start_daemon(
    port: int = DEFAULT_PORT,
    paths: dict[str, Path] | None = None,
) -> dict[str, Any]:
    """Start the resident daemon; no-op when it is already running on this port."""
    paths = paths or daemon_paths()
    if is_running(paths) and current_port(paths) == port:
        return {"started": False, "port": port, "detail": "already running"}
    DAEMON_DIR.mkdir(parents=True, exist_ok=True)
    log_file = paths["log"].open("ab")
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "rhyax.cli",
            "enforce-daemon",
            "--port",
            str(port),
            "--strict",
        ],
        stdout=log_file,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        close_fds=True,
    )
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if is_running(paths) and current_port(paths) == port:
            return {"started": True, "port": port, "pid": process.pid}
        time.sleep(0.1)
    return {"started": False, "port": port, "detail": "daemon did not become ready"}


def stop_daemon(paths: dict[str, Path] | None = None) -> bool:
    """Send SIGTERM to the resident daemon; True when it was running."""
    paths = paths or daemon_paths()
    if not is_running(paths):
        return False
    try:
        pid = int(paths["pid"].read_text().strip())
    except (OSError, ValueError):
        return False
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return False
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if not is_running(paths):
            return True
        time.sleep(0.1)
    return False


def read_state(paths: dict[str, Path] | None = None) -> dict[str, Any] | None:
    """The daemon's live counters snapshot; None when no state exists."""
    paths = paths or daemon_paths()
    try:
        return json.loads(paths["state"].read_text())
    except (OSError, ValueError):
        return None


__all__ = [
    "DAEMON_DIR",
    "DEFAULT_PORT",
    "current_port",
    "daemon_paths",
    "is_running",
    "read_state",
    "start_daemon",
    "stop_daemon",
    "system_paths",
]
