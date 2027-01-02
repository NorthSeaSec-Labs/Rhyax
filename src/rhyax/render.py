"""Plain-text renderers for Rhyax's human-readable evidence reports.

JSON stays the machine interface; these functions turn the report dicts the
commands already build into readable text for people. Standard library only.
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

_WIDTH = 76


def _wrap(text: str) -> str:
    return textwrap.fill(text, width=_WIDTH)


def _entry_line(entry: Any) -> str:
    if isinstance(entry, dict):
        host = str(entry.get("host", ""))
        chain = entry.get("chain") or []
        hops = [str(hop) for hop in chain if hop]
    else:
        host = str(entry)
        hops = []
    parts = [host, *hops] if host else hops
    return "  " + "  ->  ".join(parts)


def render_check(report: dict) -> str:
    """Render a CNAME-cloak check report as plain text."""
    checked = report.get("checked", 0)
    cloaked = report.get("cloaked") or []
    neutral = report.get("neutral") or []
    unresolved = report.get("unresolved") or []
    ok = report.get("ok", 0)

    sections: list[str] = [
        "Rhyax CNAME cloak check",
        f"Checked {checked} hosts from the register.",
    ]
    if cloaked:
        lines = ["Cloaked (first-party name hiding a third party):"]
        lines.extend(_entry_line(entry) for entry in cloaked)
        sections.append("\n".join(lines))
    if neutral:
        lines = ["Neutral CDN (legitimate content-delivery use):"]
        lines.extend(_entry_line(entry) for entry in neutral)
        sections.append("\n".join(lines))
    if unresolved:
        lines = ["Unresolved:"]
        for entry in unresolved:
            if isinstance(entry, dict):
                host = str(entry.get("host", ""))
            else:
                host = str(entry)
            if host:
                lines.append(f"  {host}")
        if len(lines) > 1:
            sections.append("\n".join(lines))
    sections.append(f"OK: {ok}   Unresolved: {len(unresolved)}")
    sections.append(
        _wrap(
            "What this means: a hostname that belongs to one party but points at another "
            "is how trackers hide behind first-party names (the Sift beacon used exactly "
            "this). These are flags for review, not blocks."
        )
    )
    return "\n\n".join(sections) + "\n"


def _pick_sample(state: dict) -> dict | None:
    """Return the single scrubbed sample record to display, if any."""
    sample = state.get("sample")
    if not isinstance(sample, dict) or not sample:
        return None
    if isinstance(sample.get("type"), str):
        return sample
    if any(isinstance(value, dict) for value in sample.values()):
        by_type = state.get("by_type")
        if isinstance(by_type, dict):
            for record_type in by_type:
                candidate = sample.get(record_type)
                if isinstance(candidate, dict):
                    return candidate
        for candidate in sample.values():
            if isinstance(candidate, dict):
                return candidate
        return None
    return sample


def render_cache_report(report: dict) -> str:
    """Render an opt-in local cache/state report as plain text."""
    state = report.get("state") or {}
    records = state.get("records", 0)
    by_type = state.get("by_type") or {}
    http_cache = report.get("http_cache")

    sections: list[str] = ["Rhyax cache report"]
    sections.append(
        _wrap(
            "This report was collected by you, on your machine, opt-in. It contains only "
            "the request records your client left in its own local state - never your "
            "keys, never message bodies. Identifiers are scrubbed. Nothing was sent."
        )
    )

    state_lines = [f"Your client's local state holds {records} request records:"]
    if isinstance(by_type, dict):
        width = max((len(str(name)) for name in by_type), default=0)
        for name, count in by_type.items():
            state_lines.append(f"  {str(name).ljust(width)} x{count}")
    sample = _pick_sample(state)
    if sample is not None:
        encoded = json.dumps(sample, ensure_ascii=False, sort_keys=True)
        state_lines.append("")
        state_lines.append(f"(Sample record, scrubbed: {encoded})")
    sections.append("\n".join(state_lines))

    if not http_cache:
        sections.append("HTTP cache: no URL-bearing cache found")
    else:
        entries = http_cache.get("entries", 0)
        claude_entries = http_cache.get("claude_entries", 0)
        unique = http_cache.get("unique") or []
        cache_lines = [
            f"HTTP cache: {entries} URL keys, {claude_entries} on register hosts, "
            f"{len(unique)} unique"
        ]
        for item in unique:
            url = item.get("url", "") if isinstance(item, dict) else str(item)
            if url:
                cache_lines.append(f"  {url}")
        sections.append("\n".join(cache_lines))

    sections.append(
        _wrap("Keep this report only if you want the receipt. Sharing it is your decision.")
    )
    return "\n\n".join(sections) + "\n"


def render_share(report: dict) -> str:
    """Render a sanitized share report as plain text."""
    report_id = report.get("report_id", "")
    flows = report.get("unknown_flows") or []

    sections: list[str] = [f"Rhyax share report (id {report_id})"]
    intro = _wrap(
        f"Your client contacted {len(flows)} endpoints the register does not know yet. "
        "Paths are sanitized - identifiers replaced with placeholders, query strings removed."
    )
    listed = _wrap(
        "What is listed: request metadata only (method, host, path shape). No headers, "
        "values, bodies, IPs, timestamps, or account identifiers."
    )
    sections.append(intro + "\n" + listed)
    if flows:
        lines = []
        for flow in flows:
            if isinstance(flow, dict):
                method = str(flow.get("method", ""))
                host = str(flow.get("host", ""))
                path = str(flow.get("path", ""))
            else:
                method, host, path = "", "", str(flow)
            lines.append(f"  {method}  {host}  {path}")
        sections.append("\n".join(lines))
    sections.append(
        _wrap(
            "These flow into the community register once you choose to submit them. "
            "The tool sends nothing by itself."
        )
    )
    return "\n\n".join(sections) + "\n"


def write_text(path: Path, text: str) -> Path:
    """Create parent directories, write ``text`` as UTF-8, and return the path."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


__all__ = ["render_cache_report", "render_check", "render_share", "write_text"]
