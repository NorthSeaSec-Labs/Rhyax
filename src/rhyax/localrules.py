"""User-local rule overrides (strict failure-mode fix).

``rhyax allow`` adds a local allow rule so a newly-dropped functional path works
immediately, without waiting for the register update. The drop stays recorded
and remains part of ``rhyax share`` — a local override never silences discovery.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

RULES_FILE = Path.home() / ".config" / "rhyax" / "local-rules.json"


def load(path: Path | None = None) -> dict[str, Any]:
    target = path or RULES_FILE
    if not target.is_file():
        return {"allow": []}
    try:
        data = json.loads(target.read_text())
    except ValueError:
        return {"allow": []}
    if not isinstance(data, dict) or not isinstance(data.get("allow"), list):
        return {"allow": []}
    return data


def add(host: str, path: str, path_config: Path | None = None) -> bool:
    """Add a local allow rule; False when it already exists."""
    target = path_config or RULES_FILE
    data = load(target)
    for rule in data["allow"]:
        if rule.get("host") == host and rule.get("path") == path:
            return False
    data["allow"].append({"host": host, "path": path})
    data["allow"].sort(key=lambda rule: (rule["host"], rule["path"]))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    return True


def remove(host: str, path: str, path_config: Path | None = None) -> bool:
    """Remove a local allow rule; False when it did not exist."""
    target = path_config or RULES_FILE
    data = load(target)
    before = len(data["allow"])
    data["allow"] = [
        rule for rule in data["allow"]
        if not (rule.get("host") == host and rule.get("path") == path)
    ]
    if len(data["allow"]) == before:
        return False
    target.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    return True


def as_register_rules() -> list[dict[str, Any]]:
    """Local allows in the register allow-rule shape (client-agnostic)."""
    return [
        {
            "client": rule.get("client", ""),
            "versions": [],
            "host": str(rule["host"]),
            "path": str(rule["path"]),
        }
        for rule in load()["allow"]
    ]


__all__ = ["RULES_FILE", "add", "as_register_rules", "load", "remove"]
