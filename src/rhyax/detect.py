"""Installed Claude client detection.

Read-only file inspection — no execution, no network, no writes. Detects Claude Desktop
from the dpkg status database and Claude Code CLI from PATH, deriving the version from
the binary's own bytes without running it.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

_CLI_BINARY_NAME = "claude"
_DESKTOP_PACKAGE = "claude-desktop"
_DESKTOP_BINARY = Path("/usr/lib/claude-desktop/claude-desktop")
_VERSION_RE = re.compile(rb"2\.\d+\.\d+")
_CHUNK_SIZE = 65536


@dataclass(frozen=True)
class DetectedClient:
    """An installed Claude client found by read-only file inspection."""

    client_name: str
    version: str | None
    binary_path: Path
    sha256: str | None


def sha256_file(path: Path) -> str:
    """Return the lowercase SHA-256 hex digest of ``path``, streamed in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def _hash_or_none(path: Path) -> str | None:
    try:
        return sha256_file(path)
    except OSError:
        return None


def _scan_versions(path: Path) -> list[str]:
    """All ``2.x.y`` version strings in the binary's bytes, most frequent first."""
    try:
        data = path.read_bytes()
    except OSError:
        return []
    counts: Counter[bytes] = Counter(_VERSION_RE.findall(data))
    if not counts:
        return []
    return [version.decode("ascii") for version, _count in counts.most_common()]


def _scan_version(path: Path) -> str | None:
    """Most frequent ``2.x.y`` string; None when none found."""
    versions = _scan_versions(path)
    return versions[0] if versions else None


def version_candidates(path: Path) -> list[str]:
    """All version-string candidates found in ``path`` (for register disambiguation)."""
    return _scan_versions(path)


def detect_desktop(
    dpkg_status: Path = Path("/var/lib/dpkg/status"),
    binary_path: Path = _DESKTOP_BINARY,
) -> list[DetectedClient]:
    """Detect Claude Desktop from the dpkg status database."""
    try:
        text = dpkg_status.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    version: str | None = None
    found_block = False
    for block in text.split("\n\n"):
        fields: dict[str, str] = {}
        for line in block.splitlines():
            if ":" in line:
                key, _, value = line.partition(":")
                fields[key] = value.strip()
        if fields.get("Package") != _DESKTOP_PACKAGE:
            continue
        if "installed" not in fields.get("Status", ""):
            continue
        version = fields.get("Version")
        found_block = True
        break

    if not found_block:
        return []
    if not binary_path.is_file():
        return []
    return [
        DetectedClient(
            client_name=_DESKTOP_PACKAGE,
            version=version,
            binary_path=binary_path,
            sha256=_hash_or_none(binary_path),
        )
    ]


def detect_cli(env_path: str | None = None) -> list[DetectedClient]:
    """Detect Claude Code CLI binaries on PATH (deduped by resolved path)."""
    raw_path = env_path if env_path is not None else os.environ.get("PATH", "")
    seen: set[Path] = set()
    found: list[DetectedClient] = []
    for directory in raw_path.split(os.pathsep):
        if not directory:
            continue
        candidate = Path(directory) / _CLI_BINARY_NAME
        if not candidate.is_file():
            continue
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        found.append(
            DetectedClient(
                client_name="claude-code",
                version=_scan_version(resolved),
                binary_path=resolved,
                sha256=_hash_or_none(resolved),
            )
        )
    return found


def discover(
    dpkg_status: Path = Path("/var/lib/dpkg/status"),
    env_path: str | None = None,
    desktop_binary: Path = _DESKTOP_BINARY,
) -> list[DetectedClient]:
    """Detect Claude Desktop and Claude Code CLI installations."""
    return detect_desktop(dpkg_status, desktop_binary) + detect_cli(env_path)


__all__ = [
    "DetectedClient",
    "detect_cli",
    "detect_desktop",
    "discover",
    "sha256_file",
    "version_candidates",
]
