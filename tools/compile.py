"""Rule compiler: register entries -> the versioned, checksummed artifact the engine consumes.

The interface contract: the engine consumes exactly one artifact per update.
This tool validates ``data/register/*.json`` against the normative schema rules
(``data/schema.json`` mirrors them; this module enforces them) and emits
``build/rules.json`` plus a manifest with schema/data versions and a content sha256.
Deterministic output: sorted everywhere, stable JSON. Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

CATEGORIES = {"endpoint", "switch", "identifier"}
CLASSIFICATIONS = {"telemetry-only", "mixed", "functional", None}
ACTIONS = {
    "set-switch", "stub", "scrub-field", "spoof",
    "block-host", "drop-path", "allow", "informational",
}
EVIDENCE_CLASSES = {
    "declared", "code-capability", "observed-access",
    "observed-transmission", "inferred",
}
GRADES = {"A", "B", "C"}
STATUSES = {"verified", "derived-pending"}


def _fail(message: str) -> None:
    raise ValueError(message)


def validate_entry(client: str, entry: dict[str, Any]) -> None:
    versions = entry.get("versions")
    if not isinstance(versions, list) or not versions:
        _fail(f"{client}: entry without non-empty versions: {entry.get('value')!r}")
    if not all(isinstance(v, str) and v for v in versions):
        _fail(f"{client}: versions must be non-empty strings: {versions!r}")
    if entry.get("category") not in CATEGORIES:
        _fail(f"{client}: bad category: {entry.get('category')!r}")
    if entry.get("classification") not in CLASSIFICATIONS:
        _fail(f"{client}: bad classification: {entry.get('classification')!r}")
    if entry.get("action") not in ACTIONS:
        _fail(f"{client}: bad action: {entry.get('action')!r}")
    if not isinstance(entry.get("value"), str) or not entry["value"]:
        _fail(f"{client}: empty value")
    if entry.get("evidence_class") not in EVIDENCE_CLASSES:
        _fail(f"{client}: bad evidence_class: {entry.get('evidence_class')!r}")
    if entry.get("grade") not in GRADES:
        _fail(f"{client}: bad grade: {entry.get('grade')!r}")
    provenance = entry.get("provenance")
    if not isinstance(provenance, list) or not provenance:
        _fail(f"{client}: entry without provenance: {entry.get('value')!r}")
    if not all(isinstance(p, str) and p for p in provenance):
        _fail(f"{client}: provenance entries must be non-empty strings")
    if entry.get("status") not in STATUSES:
        _fail(f"{client}: bad status: {entry.get('status')!r}")
    if entry.get("location") not in ("header", "body", None):
        _fail(f"{client}: bad location: {entry.get('location')!r}")
    if entry.get("apply_mode") not in ("env", "launch-flag", "settings-file", None):
        _fail(f"{client}: bad apply_mode: {entry.get('apply_mode')!r}")
    if entry.get("category") == "endpoint" and not isinstance(entry.get("host"), str):
        _fail(f"{client}: endpoint entry without host: {entry.get('value')!r}")
    template = entry.get("response_template")
    if template is not None:
        if not isinstance(template, dict) or "status" not in template:
            _fail(f"{client}: response_template must carry a status: {entry.get('value')!r}")
        if not isinstance(template["status"], int):
            _fail(f"{client}: response_template.status must be an int")
        for key in ("content_type", "body"):
            if key in template and template[key] is not None and not isinstance(template[key], str):
                _fail(f"{client}: response_template.{key} must be a string or null")


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def compile_rules(data_dir: Path, data_version: str) -> dict[str, Any]:
    entries: list[tuple[str, dict[str, Any]]] = []
    for path in sorted(data_dir.glob("*.json")):
        raw = json.loads(path.read_text())
        client = raw.get("client")
        if client not in ("claude-code", "claude-desktop"):
            _fail(f"{path}: unknown client {client!r}")
        raw_entries = raw.get("entries")
        if not isinstance(raw_entries, list):
            _fail(f"{path}: entries must be a list")
        for entry in raw_entries:
            validate_entry(str(client), entry)
            entries.append((str(client), entry))

    hosts_blocklist = sorted(
        {e["value"] for client, e in entries
         if e["action"] == "block-host"}
    )
    hosts_watch = sorted(
        {e["host"] for _client, e in entries
         if isinstance(e.get("host"), str) and e["host"]}
    )
    path_rules = [
        {
            "client": client,
            "versions": e["versions"],
            "host": e["host"],
            "path": e["value"],
            "action": e["action"],
            "response_template": e["response_template"],
        }
        for client, e in entries
        if e["action"] in ("stub", "drop-path")
    ]
    allow_rules = [
        {
            "client": client,
            "versions": e["versions"],
            "host": e["host"],
            "path": e["value"],
        }
        for client, e in entries
        if e["action"] == "allow"
    ]
    allow_rules.sort(key=lambda rule: (rule["client"], rule["host"], rule["path"]))
    path_rules.sort(key=lambda rule: (rule["client"], rule["host"], rule["path"]))
    deduped_path_rules: list[dict[str, Any]] = []
    seen_paths: set[tuple[str, str, str, str]] = set()
    for rule in path_rules:
        key = (rule["client"], rule["host"], rule["path"], rule["action"])
        if key in seen_paths:
            continue
        seen_paths.add(key)
        deduped_path_rules.append(rule)
    path_rules = deduped_path_rules
    switches = [
        {
            "client": client,
            "versions": e["versions"],
            "switch": e["value"],
            "detail": e["detail"],
            "apply_mode": e.get("apply_mode"),
            "apply_path": e.get("apply_path"),
            "apply_key": e.get("apply_key"),
            "apply_value": e.get("apply_value"),
        }
        for client, e in entries
        if e["action"] == "set-switch"
    ]
    switches.sort(key=lambda rule: (rule["client"], rule["switch"]))
    scrub_rules = [
        {
            "client": client,
            "versions": e["versions"],
            "field": e["value"],
            "action": e["action"],
            "location": e.get("location") or "header",
        }
        for client, e in entries
        if e["action"] in ("scrub-field", "spoof")
    ]
    scrub_rules.sort(key=lambda rule: (rule["client"], rule["field"]))
    informational = sum(1 for _client, e in entries if e["action"] == "informational")
    register_versions: dict[str, list[str]] = {}
    for client, e in entries:
        register_versions.setdefault(client, set()).update(e["versions"])
    register_versions = {
        client: sorted(
            versions,
            key=lambda version: tuple(int(part) for part in version.split(".")),
        )
        for client, versions in sorted(register_versions.items())
    }

    body: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "data_version": data_version,
        "hosts_blocklist": hosts_blocklist,
        "hosts_watch": hosts_watch,
        "path_rules": path_rules,
        "allow_rules": allow_rules,
        "switches": switches,
        "scrub_rules": scrub_rules,
        "register_versions": register_versions,
        "informational_count": informational,
    }
    rules_text = _canonical_json(body) + "\n"
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "data_version": data_version,
        "built_at": datetime.now(UTC).isoformat(),
        "sha256": hashlib.sha256(rules_text.encode()).hexdigest(),
        "entry_count": len(entries),
    }
    return {"rules": json.loads(rules_text), "rules_text": rules_text, "manifest": manifest}


def main() -> int:
    parser = argparse.ArgumentParser(description="Compile the register into the engine artifact")
    parser.add_argument("--data", type=Path, default=Path("data/register"))
    parser.add_argument("--version-file", type=Path, default=Path("data/VERSION"))
    parser.add_argument("--out", type=Path, default=Path("build"))
    parser.add_argument(
        "--bundle",
        type=Path,
        default=None,
        help="also write the artifact into the engine package (src/rhyax/data)",
    )
    args = parser.parse_args()

    data_version = args.version_file.read_text().strip()
    if not data_version:
        _fail(f"empty data version in {args.version_file}")
    result = compile_rules(args.data, data_version)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "rules.json").write_text(result["rules_text"])
    (args.out / "manifest.json").write_text(_canonical_json(result["manifest"]) + "\n")
    if args.bundle is not None:
        args.bundle.mkdir(parents=True, exist_ok=True)
        (args.bundle / "rules.json").write_text(result["rules_text"])
        (args.bundle / "manifest.json").write_text(_canonical_json(result["manifest"]) + "\n")
    print(
        f"compiled {result['manifest']['entry_count']} entries -> "
        f"{args.out / 'rules.json'} (data_version={data_version}, "
        f"sha256={result['manifest']['sha256'][:12]}…)"
        + (f" + bundle {args.bundle / 'rules.json'}" if args.bundle is not None else "")
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
