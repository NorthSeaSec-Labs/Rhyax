"""Compiled rule artifact loading (rule-artifact interface contract).

The engine consumes exactly one artifact per update: ``rules.json`` plus its
``manifest.json``. Loading always verifies the content sha256 against the manifest and
fails closed on any mismatch — the engine never enforces unverified rules.
Offline-first: the bundled artifact ships inside the package; ``--rules`` overrides it.
"""

from __future__ import annotations

import hashlib
import importlib.resources
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1


@dataclass(frozen=True)
class RuleSet:
    """Verified compiled rules for one data version."""

    schema_version: int
    data_version: str
    sha256: str
    hosts_blocklist: tuple[str, ...]
    hosts_watch: tuple[str, ...]
    path_rules: tuple[dict[str, Any], ...]
    allow_rules: tuple[dict[str, Any], ...]
    switches: tuple[dict[str, Any], ...]
    scrub_rules: tuple[dict[str, Any], ...]
    register_versions: dict[str, list[str]]


def _verify_checksum(rules_text: str, expected: str) -> str:
    actual = hashlib.sha256(rules_text.encode()).hexdigest()
    if actual != expected:
        raise ValueError(
            f"rule artifact checksum mismatch: manifest says {expected[:12]}…, "
            f"content is {actual[:12]}… — refusing to use unverified rules"
        )
    return actual


def load_rules(rules_path: Path, manifest_path: Path) -> RuleSet:
    """Load and verify one compiled rule artifact; raise ValueError on any problem."""
    rules_text = rules_path.read_text(encoding="utf-8")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("rule manifest must be a JSON object")
    expected = manifest.get("sha256")
    if not isinstance(expected, str) or len(expected) != 64:
        raise ValueError("rule manifest missing a valid sha256")
    actual = _verify_checksum(rules_text, expected)

    rules = json.loads(rules_text)
    if not isinstance(rules, dict):
        raise ValueError("rules artifact must be a JSON object")
    if rules.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(
            f"unsupported rule schema {rules.get('schema_version')!r}; "
            f"this engine supports {SCHEMA_VERSION}"
        )
    data_version = rules.get("data_version")
    if not isinstance(data_version, str) or not data_version:
        raise ValueError("rules artifact missing data_version")
    register_versions = rules.get("register_versions", {})
    if not isinstance(register_versions, dict):
        raise ValueError("register_versions must be an object")

    return RuleSet(
        schema_version=SCHEMA_VERSION,
        data_version=data_version,
        sha256=actual,
        hosts_blocklist=tuple(rules.get("hosts_blocklist", ())),
        hosts_watch=tuple(rules.get("hosts_watch", ())),
        path_rules=tuple(rules.get("path_rules", ())),
        allow_rules=tuple(rules.get("allow_rules", ())),
        switches=tuple(rules.get("switches", ())),
        scrub_rules=tuple(rules.get("scrub_rules", ())),
        register_versions={
            str(client): [str(v) for v in versions]
            for client, versions in register_versions.items()
        },
    )


def bundled_paths() -> tuple[Path, Path]:
    """Paths of the artifact bundled inside the package."""
    data = importlib.resources.files("rhyax").joinpath("data")
    return data.joinpath("rules.json"), data.joinpath("manifest.json")


def user_paths(data_dir: Path | None = None) -> tuple[Path, Path]:
    """Paths of the user data directory artifact (the update target)."""
    directory = data_dir if data_dir is not None else Path.home() / ".config" / "rhyax" / "data"
    return directory / "rules.json", directory / "manifest.json"


def resolve_paths(
    rules_override: Path | None = None,
    data_dir: Path | None = None,
) -> tuple[Path, Path, str]:
    """Resolve the artifact source: override dir, user data dir, then bundled."""
    if rules_override is not None:
        return (
            rules_override / "rules.json",
            rules_override / "manifest.json",
            "override",
        )
    user_rules, user_manifest = user_paths(data_dir)
    if user_rules.is_file() and user_manifest.is_file():
        return user_rules, user_manifest, "user"
    bundled_rules, bundled_manifest = bundled_paths()
    return Path(bundled_rules), Path(bundled_manifest), "bundled"


def load_bundled() -> RuleSet:
    """Load the bundled artifact (the factory fallback)."""
    rules_path, manifest_path = bundled_paths()
    return load_rules(Path(rules_path), Path(manifest_path))


__all__ = ["RuleSet", "load_bundled", "load_rules", "resolve_paths", "user_paths"]
