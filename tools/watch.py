"""Release-feed watcher for the scheduled CI detection loop (maintenance loop).

Compares the configured release feed against the register's known versions; when a
newer version appears, it prints the release coordinates so the workflow can fetch
both artifacts, run the extractor/diff, and open the draft PR.

Feed sources are operator-side configuration (environment variables) so the loop
never hardcodes unverified coordinates:

- CLI_FEED_URL — npm registry package endpoint, e.g.
  https://registry.npmjs.org/@anthropic-ai/claude-code  (package name to be confirmed
  once the feeds are configured; the registry JSON shape is the stable contract)
- DESKTOP_FEED_URL — apt Packages index (flat text), e.g. the Anthropic Linux repo
  Packages URL
- CLI_DIST_TARBALL / DESKTOP_DEB_URL — artifact fetch URLs for the extractor; when
  set, the watcher emits them next to the versions.

Output is one JSON line per client with {"client", "known_versions", "latest",
"newer": bool, "fetch": [{"version", "url"}]}. No execution, no secrets, read-only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

_VERSION_KEY = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def _version_tuple(version: str) -> tuple[int, ...]:
    parts = version.split(".")
    if not all(part.isdigit() for part in parts) or not parts:
        raise ValueError(f"invalid version: {version!r}")
    return tuple(int(part) for part in parts)


def _known_versions(data_dir: Path, client: str) -> list[str]:
    raw = json.loads((data_dir / f"{client}.json").read_text())
    versions: set[str] = set()
    for entry in raw.get("entries", []):
        versions.update(str(v) for v in entry.get("versions", []))
    return sorted(versions, key=_version_tuple)


def _fetch_text(url: str) -> str:
    with urllib.request.urlopen(url, timeout=30) as response:
        return response.read().decode("utf-8")


def _npm_latest_versions(url: str) -> list[tuple[str, str]]:
    """(version, tarball) pairs from the npm registry endpoint, newest first."""
    raw = json.loads(_fetch_text(url))
    versions = raw.get("versions", {})
    pairs: list[tuple[str, str]] = []
    for version, meta in versions.items():
        if _VERSION_KEY.match(version):
            pairs.append((version, str(meta.get("dist", {}).get("tarball", ""))))
    return sorted(pairs, key=lambda pair: _version_tuple(pair[0]), reverse=True)


def _apt_latest_version(url: str) -> list[tuple[str, str]]:
    """(version, deb url) from an apt Packages index; newest first."""
    text = _fetch_text(url)
    pairs: list[tuple[str, str]] = []
    current: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            if "Version" in current:
                pairs.append((current["Version"], current.get("Filename", "")))
            current = {}
            continue
        key, _, value = line.partition(":")
        current[key.strip()] = value.strip()
    if "Version" in current:
        pairs.append((current["Version"], current.get("Filename", "")))
    return sorted(pairs, key=lambda pair: _version_tuple(pair[0]), reverse=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Watch release feeds against the register")
    parser.add_argument("--data", type=Path, default=Path("data/register"))
    args = parser.parse_args()

    report: dict[str, Any] = {}
    import os

    cli_feed = os.environ.get("CLI_FEED_URL")
    if cli_feed:
        latest = _npm_latest_versions(cli_feed)
        known = _known_versions(args.data, "claude-code")
        newest = latest[0][0] if latest else None
        report["claude-code"] = {
            "known_versions": known,
            "latest": newest,
            "newer": newest is not None and newest not in known,
            "fetch": latest[:2] if newest is not None else [],
        }

    desktop_feed = os.environ.get("DESKTOP_FEED_URL")
    if desktop_feed:
        latest = _apt_latest_version(desktop_feed)
        known = _known_versions(args.data, "claude-desktop")
        newest = latest[0][0] if latest else None
        report["claude-desktop"] = {
            "known_versions": known,
            "latest": newest,
            "newer": newest is not None and newest not in known,
            "fetch": latest[:2] if newest is not None else [],
        }

    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
