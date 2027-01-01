"""Network-level telemetry-host blocking via nftables (privileged daemon, tier 2).

The root daemon installs an inet table that drops the user's traffic to
telemetry-only hosts at the kernel level — Claude cannot bypass it without
root. Hostnames are resolved at install time; unresolvable hosts are skipped
and reported.
"""

from __future__ import annotations

import socket
import subprocess
from pathlib import Path
from typing import Any

TABLE = "rhyax"
_V4_SET = "telemetry_hosts_v4"
_V6_SET = "telemetry_hosts_v6"


def _resolve(host: str) -> tuple[list[str], list[str]]:
    v4: list[str] = []
    v6: list[str] = []
    try:
        for info in socket.getaddrinfo(host, None):
            address = info[4][0]
            if ":" in address:
                if address not in v6:
                    v6.append(address)
            elif address not in v4:
                v4.append(address)
    except OSError:
        pass
    return v4, v6


def install_blocklist(hosts: list[str]) -> dict[str, Any]:
    """Install the nft drop table; returns installed/unresolved hosts."""
    v4_all: list[str] = []
    v6_all: list[str] = []
    unresolved: list[str] = []
    for host in sorted(set(hosts)):
        v4, v6 = _resolve(host)
        if not v4 and not v6:
            unresolved.append(host)
        v4_all.extend(v4)
        v6_all.extend(v6)
    v4_elements = ", ".join(sorted(set(v4_all)))
    v6_elements = ", ".join(sorted(set(v6_all)))
    v4_set = (
        f"  set {_V4_SET} {{ type ipv4_addr; flags interval; elements = {{ {v4_elements} }} }}"
        if v4_elements
        else f"  set {_V4_SET} {{ type ipv4_addr; flags interval; }}"
    )
    v6_set = (
        f"  set {_V6_SET} {{ type ipv6_addr; flags interval; elements = {{ {v6_elements} }} }}"
        if v6_elements
        else f"  set {_V6_SET} {{ type ipv6_addr; flags interval; }}"
    )
    ruleset = [
        f"add table inet {TABLE}",
        f"flush table inet {TABLE}",
        f"table inet {TABLE} {{",
        v4_set,
        v6_set,
        "  chain output {",
        "    type filter hook output priority 0; policy accept;",
    ]
    if v4_elements:
        ruleset.append(f"    ip daddr @{_V4_SET} counter drop")
    if v6_elements:
        ruleset.append(f"    ip6 daddr @{_V6_SET} counter drop")
    ruleset.extend(["  }", "}"])
    subprocess.run(["nft", "-f", "-"], input="\n".join(ruleset), text=True, check=True)
    return {"installed": len(set(v4_all)) + len(set(v6_all)), "unresolved": unresolved}


def remove_blocklist() -> bool:
    """Remove the nft table; True when it existed."""
    try:
        probe = subprocess.run(
            ["nft", "list", "table", "inet", TABLE],
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        return False
    if probe.returncode != 0:
        return False
    subprocess.run(["nft", "delete", "table", "inet", TABLE], check=True)
    return True


def blocklist_installed() -> bool:
    try:
        probe = subprocess.run(
            ["nft", "list", "table", "inet", TABLE],
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        return False
    return probe.returncode == 0


__all__ = [
    "blocklist_installed",
    "install_blocklist",
    "remove_blocklist",
]
