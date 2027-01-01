"""Tamper-evidence helpers for tier-1 anti-sabotage.

- ``record_install_manifest`` hashes the installed rhyax modules at ``block`` time;
  the daemon verifies them at every start and refuses to enforce a patched install.
- ``chain_append``/``verify_chain`` hash-chain the daemon's state and flow writes;
  ``status`` re-verifies and reports any break.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

MODULES = (
    "apply.py",
    "ca.py",
    "cli.py",
    "daemon.py",
    "detect.py",
    "enforce.py",
    "localrules.py",
    "rules.py",
    "share.py",
    "update.py",
    "__init__.py",
)


def module_hashes(package_dir: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for name in MODULES:
        path = package_dir / name
        if not path.is_file():
            continue
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def record_install_manifest(package_dir: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps({"modules": module_hashes(package_dir)}, indent=2, sort_keys=True) + "\n"
    )


def verify_install_manifest(package_dir: Path, manifest: Path) -> tuple[bool, list[str]]:
    """(ok, changed_modules) — the daemon refuses to start when not ok."""
    if not manifest.is_file():
        return False, ["no install manifest"]
    try:
        recorded = json.loads(manifest.read_text()).get("modules", {})
    except ValueError:
        return False, ["unreadable install manifest"]
    changed = []
    for name, digest in module_hashes(package_dir).items():
        if recorded.get(name) != digest:
            changed.append(name)
    missing = [name for name in recorded if name not in module_hashes(package_dir)]
    return (not changed and not missing), changed + [f"missing:{m}" for m in missing]


def _chain_line(seq: int, prev: str, kind: str, payload: Any) -> str:
    body = json.dumps(
        {"seq": seq, "kind": kind, "prev": prev, "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(body.encode()).hexdigest()
    return json.dumps({"seq": seq, "kind": kind, "prev": prev, "hash": digest,
                       "payload": payload}, sort_keys=True) + "\n"


def chain_append(chain_path: Path, kind: str, payload: Any) -> None:
    """Append one chained event; state writes and flow appends call this."""
    lines = chain_path.read_text().splitlines() if chain_path.is_file() else []
    prev = json.loads(lines[-1])["hash"] if lines else "0" * 64
    seq = (json.loads(lines[-1])["seq"] + 1) if lines else 1
    with chain_path.open("a") as handle:
        handle.write(_chain_line(seq, prev, kind, payload))


def verify_chain(chain_path: Path) -> dict[str, Any]:
    """Replay the chain; report its length and whether it holds."""
    if not chain_path.is_file():
        return {"entries": 0, "intact": True}
    prev = "0" * 64
    entries = 0
    for line in chain_path.read_text().splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            return {"entries": entries, "intact": False, "broken_at": entries + 1}
        if event.get("prev") != prev:
            return {"entries": entries, "intact": False, "broken_at": entries + 1}
        body = json.dumps(
            {"seq": event["seq"], "kind": event["kind"], "prev": event["prev"],
             "payload": event["payload"]},
            sort_keys=True,
            separators=(",", ":"),
        )
        if hashlib.sha256(body.encode()).hexdigest() != event.get("hash"):
            return {"entries": entries, "intact": False, "broken_at": entries + 1}
        prev = event["hash"]
        entries += 1
    return {"entries": entries, "intact": True}


__all__ = [
    "MODULES",
    "chain_append",
    "record_install_manifest",
    "verify_chain",
    "verify_install_manifest",
]
