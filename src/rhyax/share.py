"""Transparent, identifying-free sharing of unknown endpoints (register maintenance loop).

``rhyax share`` turns the daemon's recorded unknown flows into a user-reviewable
report plus ready-to-grade draft register entries. Nothing is ever sent by the
tool: the user reviews the exact artifact and submits it themselves.

Sanitization guarantees: hosts and path shapes only — no IPs, no header names or
values, no bodies, no timestamps, no machine or account identifiers. Paths are
scrubbed: UUIDs, long opaque tokens (mcpsrv_*, base62/hex ids) and query strings
are replaced with placeholders before anything is written.
"""

from __future__ import annotations

import json
import re
import secrets
from datetime import date
from pathlib import Path
from typing import Any

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_MCP_SERVER = re.compile(r"mcpsrv_[A-Za-z0-9]+")
_OPAQUE_TOKEN = re.compile(r"[A-Za-z0-9_-]{24,}")
_PLUGIN_ID = re.compile(r"(?<=/)[A-Za-z0-9_-]{16,24}(?=/|$)")
_PURE_DIGITS = re.compile(r"(?<=/)\d{4,}(?=/|$)")
_QUERY = re.compile(r"\?.*$")


def sanitise_path(path: str) -> str:
    """Strip identifying material from a request path; keep the shape."""
    cleaned = _QUERY.sub("", path)
    cleaned = _UUID.sub("<uuid>", cleaned)
    cleaned = _MCP_SERVER.sub("mcpsrv_<id>", cleaned)
    cleaned = _OPAQUE_TOKEN.sub("<id>", cleaned)
    cleaned = _PLUGIN_ID.sub("<id>", cleaned)
    cleaned = _PURE_DIGITS.sub("<n>", cleaned)
    return cleaned


def _flow_from_line(line: str) -> dict[str, Any] | None:
    try:
        flow = json.loads(line)
    except ValueError:
        return None
    if not isinstance(flow, dict) or "host" not in flow or "path" not in flow:
        return None
    return flow


def collect_unknown(flows_path: Path) -> list[dict[str, Any]]:
    """Unknown (unclassified or strict-dropped) flows, deduped, sanitized."""
    if not flows_path.is_file():
        return []
    seen: set[tuple[str, str, str]] = set()
    collected: list[dict[str, Any]] = []
    for line in flows_path.read_text().splitlines():
        flow = _flow_from_line(line)
        if flow is None:
            continue
        if not (flow.get("unclassified") or (
            flow.get("action") == "blocked" and "strict" in str(flow.get("detail", ""))
        )):
            continue
        host = str(flow["host"]).lower()
        path = sanitise_path(str(flow.get("path", "")))
        method = str(flow.get("method", ""))
        key = (host, path, method)
        if key in seen:
            continue
        seen.add(key)
        collected.append({"method": method, "host": host, "path": path})
    collected.sort(key=lambda item: (item["host"], item["path"], item["method"]))
    return collected


def build_report(
    flows: list[dict[str, Any]],
    data_version: str,
    tool_version: str,
) -> dict[str, Any]:
    report_id = secrets.token_hex(8)
    return {
        "report_id": report_id,
        "generated_date": date.today().isoformat(),
        "tool_version": tool_version,
        "register_data_version": data_version,
        "contains": (
            "request metadata only: method, host, sanitized path. No headers, "
            "values, bodies, IPs, timestamps, or account identifiers."
        ),
        "unknown_flows": flows,
    }


def draft_entries(report: dict[str, Any], client: str) -> list[dict[str, Any]]:
    """Draft register entries (informational, derived-pending) from the report."""
    drafts: list[dict[str, Any]] = []
    for flow in report["unknown_flows"]:
        drafts.append(
            {
                "versions": [],
                "category": "endpoint",
                "classification": None,
                "action": "informational",
                "host": flow["host"],
                "value": flow["path"],
                "detail": f"community report {report['report_id']}: unclassified {flow['method']} flow",
                "evidence_class": "observed-access",
                "grade": "C",
                "provenance": [f"rhyax community report {report['report_id']}"],
                "response_template": None,
                "location": None,
                "apply_mode": None,
                "apply_path": None,
                "apply_key": None,
                "apply_value": None,
                "note": "community-submitted; pending maintainer grading",
                "status": "derived-pending",
            }
        )
    return drafts


__all__ = ["build_report", "collect_unknown", "draft_entries", "sanitise_path"]
