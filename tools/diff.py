"""Release diff: two scans -> draft register entries (scheduled detection loop).

Compares the scan records of two consecutive releases and emits draft register
entries for what changed: every marker whose count differs, every tengu-token
aggregate change, and every version-occurrence change. Drafts are
``derived-pending``, ``informational`` — the maintainers grade them into
stub/block/scrub actions; the CI PR carries exactly these drafts.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from extract import scan_artifact


def _entry(
    client: str,
    old_version: str,
    new_version: str,
    name: str,
    detail: str,
    old_sha: str,
    new_sha: str,
    grade: str = "B",
) -> dict[str, Any]:
    return {
        "versions": [new_version],
        "category": "identifier",
        "classification": None,
        "action": "informational",
        "value": name,
        "detail": detail,
        "evidence_class": "code-capability",
        "grade": grade,
        "provenance": [
            f"rhyax extractor static diff of official {client} artifacts: "
            f"{old_version} sha256 {old_sha} vs {new_version} sha256 {new_sha}"
        ],
        "response_template": None,
        "note": "auto-drafted change record; classification and action pending maintainer grading",
        "status": "derived-pending",
    }


def draft_entries(
    client: str,
    old_version: str,
    new_version: str,
    old_scan: dict[str, Any],
    new_scan: dict[str, Any],
) -> list[dict[str, Any]]:
    old_sha = str(old_scan["artifact_sha256"])
    new_sha = str(new_scan["artifact_sha256"])
    drafts: list[dict[str, Any]] = []

    all_markers = sorted(set(old_scan["marker_counts"]) | set(new_scan["marker_counts"]))
    for marker in all_markers:
        old_count = old_scan["marker_counts"].get(marker, 0)
        new_count = new_scan["marker_counts"].get(marker, 0)
        if old_count == new_count:
            continue
        drafts.append(
            _entry(
                client,
                old_version,
                new_version,
                marker,
                f"marker count changed {old_count} -> {new_count} between "
                f"{old_version} and {new_version}",
                old_sha,
                new_sha,
            )
        )

    old_tengu = old_scan["tengu_tokens"]
    new_tengu = new_scan["tengu_tokens"]
    if old_tengu != new_tengu:
        drafts.append(
            _entry(
                client,
                old_version,
                new_version,
                "tengu-token",
                f"tengu token count changed {old_tengu} -> {new_tengu} between "
                f"{old_version} and {new_version}",
                old_sha,
                new_sha,
            )
        )

    all_versions = sorted(set(old_scan["version_occurrences"]) | set(new_scan["version_occurrences"]))
    for version in all_versions:
        old_count = old_scan["version_occurrences"].get(version, 0)
        new_count = new_scan["version_occurrences"].get(version, 0)
        if old_count == new_count:
            continue
        drafts.append(
            _entry(
                client,
                old_version,
                new_version,
                f"version-string:{version}",
                f"version string occurrences changed {old_count} -> {new_count}",
                old_sha,
                new_sha,
            )
        )

    drafts.sort(key=lambda entry: entry["value"])
    return drafts


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Diff two releases and emit draft register entries (maintenance loop)"
    )
    parser.add_argument("--client", required=True, help="client name (claude-code or claude-desktop)")
    parser.add_argument("--old-artifact", type=Path, required=True)
    parser.add_argument("--old-version", required=True)
    parser.add_argument("--new-artifact", type=Path, required=True)
    parser.add_argument("--new-version", required=True)
    parser.add_argument("--data", type=Path, default=Path("data/register"))
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="write drafts JSON here (default: stdout)",
    )
    args = parser.parse_args()
    old_scan = scan_artifact(args.old_artifact, args.data)
    new_scan = scan_artifact(args.new_artifact, args.data)
    drafts = draft_entries(
        args.client, args.old_version, args.new_version, old_scan, new_scan
    )
    payload = {
        "client": args.client,
        "old_version": args.old_version,
        "new_version": args.new_version,
        "drafts": drafts,
    }
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text)
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
