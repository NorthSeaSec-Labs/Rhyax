"""Seed generator: migrate the salvaged research register into the product schema.

One-time, reproducible derivation of ``data/register/*.json`` from the two salvaged
JSONs produced during the research phase. Mapping rules follow the researched channel
map and the baseline-defaults rule: every classification/action derived here (rather than mechanically
copied) is marked ``derived-pending``; measured testing establishes the shipped defaults.
Response templates are left null — they come from live captures.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import urlsplit

SEED_DIR = Path(os.environ.get("RHYAX_SEED_DIR", "register-seed"))
OUT_DIR = Path(__file__).resolve().parent.parent / "data" / "register"

# Hosts the researched channel map documents as carrying nothing but telemetry
# (Datadog intake mirrors/error tracking, Sentry, the Sift hexagon CDN pair).
TELEMETRY_ONLY_HOSTS = {
    "datadoghq.com",
    "http-intake.logs.us5.datadoghq.com",
    "browser-intake-us5.datadoghq.com",
    "sentry",
    "hexagon-cdn.com",
    "hexagon-analytics.com",
}

# Hosts carrying both the product and telemetry (per the channel map).
MIXED_HOSTS = {
    "api.anthropic.com",
    "claude.ai",
    "s-cdn.anthropic.com",
    "downloads.claude.ai",
    "statsig",
    "growthbook",
    "cdn.growthbook.io",
    "claude.googleapis.com",
}

# Telemetry paths on mixed hosts: stub candidates (fire-and-forget channels).
STUB_PATHS = {
    "event_logging/v2/batch": (
        "api.anthropic.com",
        "1P telemetry event batch; stub template to be captured from live traffic",
    ),
    "/api/eval": (
        "api.anthropic.com",
        "GrowthBook eval; response carries feature flags — template must preserve the flag shape",
    ),
    "landfill/desktop/v1": (
        "claude.ai",
        "Desktop errors/crashes intake; stub template to be captured from live traffic",
    ),
}

# Documented facts that are NOT opt-outs; they must never compile to set-switch.
NON_SWITCH_FACTS = {
    "ANTHROPIC_BASE_URL",
    "CLAUDE_CODE_ENABLE_TELEMETRY",
    "OTEL_EXPORTER_OTLP_*",
    "disableEssentialTelemetry",
}

FUNCTIONAL_NOTE = "functional per the researched channel map; never neutralized"
DEFAULT_PATH_HOST = "api.anthropic.com"
PATH_HOSTS = {
    "landfill/desktop/v1": "claude.ai",
    "/api/bootstrap": "claude.ai",
}


def _is_bare_marker_name(value: str) -> bool:
    """True for version-diff record values (bare hyphenated marker names)."""
    return (
        all(part.isalnum() or part == "-" for part in value)
        and value == value.lower()
        and "." not in value
        and "/" not in value
        and "://" not in value
    )


def _host_of(clean: str) -> str | None:
    for host in sorted(TELEMETRY_ONLY_HOSTS | MIXED_HOSTS, key=len, reverse=True):
        if host in clean:
            return host
    return None


def _split_endpoint_value(value: str) -> tuple[str | None, str | None]:
    """Return (host, path) from a raw endpoint value; exactly one is non-None."""
    clean = value.replace("\\", "")
    for method in ("GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS "):
        if clean.startswith(method):
            clean = clean[len(method):]
            break
    if "://" in clean:
        split = urlsplit(clean)
        return split.netloc or None, (split.path or "/") or None
    if "/" in clean:
        for host in sorted(TELEMETRY_ONLY_HOSTS | MIXED_HOSTS, key=len, reverse=True):
            if clean.startswith(host + "/"):
                return host, clean[len(host):]
        return None, clean
    host = _host_of(clean)
    return host, None


def migrate(old_entry: dict[str, object]) -> dict[str, object]:
    old_cat = str(old_entry["category"])
    value = str(old_entry["value"])
    versions = list(old_entry["versions"])
    grade = str(old_entry["grade"])
    status = "verified" if grade == "A" else "derived-pending"
    entry: dict[str, object] = {
        "versions": versions,
        "category": old_cat if old_cat in ("endpoint", "switch", "identifier") else "identifier",
        "classification": None,
        "action": "informational",
        "value": value,
        "detail": str(old_entry["detail"]),
        "evidence_class": str(old_entry["evidence_class"]),
        "grade": grade,
        "provenance": [str(p) for p in old_entry["provenance"]],
        "response_template": None,
        "note": "",
        "status": status,
    }

    # Pipe-joined third-party lists are facts, not endpoints.
    if old_cat == "endpoint" and "|" in value:
        entry["category"] = "identifier"
        entry["note"] = "third-party listing record; informational"
        return entry
    # Version-diff records (2.1.352) carry bare marker names, not endpoint values.
    if old_cat == "endpoint" and versions == ["2.1.352"] and _is_bare_marker_name(value):
        entry["category"] = "identifier"
        entry["note"] = "version-diff record; informational"
        return entry

    if old_cat == "switch":
        # The opt-outs are corroborated across 2.1.169 -> 2.1.358; pin both
        # registered versions so the wrapper applies for either.
        entry["versions"] = ["2.1.352", "2.1.358"]
        if value in NON_SWITCH_FACTS:
            entry["note"] = "documented non-opt-out fact; informational"
        else:
            entry["action"] = "set-switch"
            entry["note"] = "documented opt-out switch; side effects in detail"
            entry["apply_mode"] = "env"
            entry["apply_key"] = value
            entry["apply_value"] = "1"
            entry["apply_path"] = None
    elif old_cat in ("identifier", "field"):
        entry["note"] = "identifier; scrub/spoof default established by measured testing"
        if old_cat == "field":
            entry["action"] = "scrub-field"
            entry["location"] = "header"
            entry["note"] = "documented transmitted header; scrub default decided by measured testing"
            entry["status"] = "derived-pending"
    elif old_cat == "endpoint":
        host, path = _split_endpoint_value(value)
        if path is not None:
            entry["host"] = PATH_HOSTS.get(
                next((pattern for pattern in PATH_HOSTS if pattern in path), ""),
                DEFAULT_PATH_HOST,
            )
            entry["value"] = path
            for pattern, (rule_host, note) in STUB_PATHS.items():
                if pattern in path:
                    entry["host"] = rule_host
                    entry["action"] = "stub"
                    entry["classification"] = "mixed"
                    entry["note"] = note
                    entry["status"] = "derived-pending"
                    break
            else:
                entry["classification"] = "functional"
                entry["note"] = FUNCTIONAL_NOTE
        else:
            entry["host"] = host
            entry["value"] = host if host is not None else value.replace("\\", "")
            if host in TELEMETRY_ONLY_HOSTS:
                entry["action"] = "block-host"
                entry["classification"] = "telemetry-only"
                entry["note"] = "telemetry-only host per the researched channel map"
                entry["status"] = "derived-pending"
            elif host in MIXED_HOSTS:
                entry["classification"] = "mixed"
                entry["note"] = "mixed host; telemetry paths are neutralized per-entry"
            else:
                entry["host"] = DEFAULT_PATH_HOST
                entry["classification"] = "functional"
                entry["note"] = FUNCTIONAL_NOTE
    return entry


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for name in ("claude-code", "claude-desktop"):
        raw = json.loads((SEED_DIR / f"{name}.json").read_text())
        migrated = {
            "client": name,
            "entries": [migrate(entry) for entry in raw["entries"]],
        }
        migrated["entries"].extend(_EXTRA_ENTRIES.get(name, []))
        target = OUT_DIR / f"{name}.json"
        target.write_text(json.dumps(migrated, indent=2, sort_keys=True) + "\n")
        print(f"{name}: {len(migrated['entries'])} entries -> {target}")


def _body_scrub_entry(path: str, note: str) -> dict[str, object]:
    return {
        "versions": ["2.1.358"],
        "category": "identifier",
        "classification": None,
        "action": "scrub-field",
        "value": path,
        "detail": note,
        "evidence_class": "observed-transmission",
        "grade": "A",
        "provenance": [
            "B1anYu claude-telemetry-audit (https://github.com/B1anYu/claude-telemetry-audit/blob/main/README.md) — live 2.1.358 capture; "
            "LiteLoaderCC claude-risk-control-report (https://github.com/LiteLoaderCC/claude-risk-control-report/blob/main/README.en.md)"
        ],
        "response_template": None,
        "location": "body",
        "apply_mode": None,
        "apply_path": None,
        "apply_key": None,
        "apply_value": None,
        "note": note,
        "status": "derived-pending",
    }


def _desktop_switch(
    name: str, detail: str, mode: str | None, key: str | None, value: object, note: str
) -> dict[str, object]:
    return {
        "versions": ["20.10192.1"],
        "category": "switch",
        "classification": None,
        "action": "set-switch" if mode else "informational",
        "value": name,
        "detail": detail,
        "evidence_class": "declared",
        "grade": "B",
        "provenance": [
            "B1anYu desktop audit (https://raw.githubusercontent.com/B1anYu/claude-telemetry-audit/c0e422cc45d986b1993545eab197e2fb09176716/telemetry/desktop.md); "
            "LiteLoaderCC claude-risk-control-report (https://raw.githubusercontent.com/LiteLoaderCC/claude-risk-control-report/main/README.en.md)"
        ],
        "response_template": None,
        "location": None,
        "apply_mode": mode,
        "apply_path": None,
        "apply_key": key,
        "apply_value": value,
        "note": note,
        "status": "derived-pending",
    }


_EXTRA_ENTRIES: dict[str, list[dict[str, object]]] = {
    "claude-code": [
        _body_scrub_entry(
            "metadata.user_id.device_id",
            "install identifier sent in model-request metadata; survives every official switch",
        ),
        _body_scrub_entry(
            "metadata.user_id.account_uuid",
            "account identifier sent in model-request metadata; survives every official switch",
        ),
        _body_scrub_entry(
            "metadata.user_id.session_id",
            "session identifier sent in model-request metadata; survives every official switch",
        ),
    ],
    "claude-desktop": [
        _desktop_switch(
            "disableAutoUpdates",
            "the only documented control for the auto-update check",
            "settings-file",
            "disableAutoUpdates",
            True,
            "settings-file path/format to be confirmed by measured testing",
        ),
        _desktop_switch(
            "analytics-consent",
            "in-app consent governing 1P usage events and browser monitoring",
            None,
            None,
            None,
            "in-app setting; mechanical application surface pending live-install confirmation",
        ),
        _desktop_switch(
            "gpc",
            "Global Privacy Control signal governing 1P usage events",
            None,
            None,
            None,
            "signal the client sends; proxy-layer injection candidate, not a local switch",
        ),
        _desktop_switch(
            "marketing-switch",
            "controls sign-up-page ad pixels",
            None,
            None,
            None,
            "account-side; EU/UK already default off",
        ),
    ],
}


if __name__ == "__main__":
    main()
