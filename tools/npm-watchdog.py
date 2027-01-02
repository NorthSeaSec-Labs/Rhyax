#!/usr/bin/env python3
"""npm retraction watchdog.

Detects versions that npm publishers remove from a package (present in the
packument's `time` map but absent from `versions`) or silently alter (a
version's dist.shasum changes between runs).
"""

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

FETCH_TIMEOUT = 30
NEW_VERSION_LIMIT = 20


def utc_now_iso():
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def encode_package(package):
    # "@scope/name" -> "@scope%2Fname"; unscoped names stay untouched.
    return urllib.parse.quote(package, safe="@")


def fetch_packument(registry, package):
    url = registry.rstrip("/") + "/" + encode_package(package)
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "npm-watchdog/1.0",
        },
    )
    with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT) as response:
        payload = response.read()
    return json.loads(payload.decode("utf-8"))


def load_state(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict):
            raise ValueError("state root is not an object")
        shasums = data.get("shasums", {})
        last_seen = data.get("last_seen", {})
        if not isinstance(shasums, dict) or not isinstance(last_seen, dict):
            raise ValueError("state fields have wrong type")
        return (
            {
                "shasums": {str(k): v for k, v in shasums.items()},
                "last_seen": {str(k): v for k, v in last_seen.items()},
            },
            None,
        )
    except FileNotFoundError:
        return (
            {"shasums": {}, "last_seen": {}},
            "state file %s not found; starting empty" % path,
        )
    except (OSError, ValueError, TypeError) as exc:
        short = " ".join(str(exc).split())[:160] or exc.__class__.__name__
        return (
            {"shasums": {}, "last_seen": {}},
            "state file %s unreadable (%s); starting empty" % (path, short),
        )


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="npm retraction watchdog")
    parser.add_argument(
        "--package", default="@anthropic-ai/claude-code", help="npm package name"
    )
    parser.add_argument(
        "--registry", default="https://registry.npmjs.org", help="npm registry URL"
    )
    parser.add_argument(
        "--state", default="./npm-watchdog-state.json", help="state file path"
    )
    parser.add_argument(
        "--out", default="./npm-watchdog-report.json", help="report output path"
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)

    state, state_note = load_state(args.state)
    if state_note:
        print("npm-watchdog: %s" % state_note, file=sys.stderr)

    try:
        packument = fetch_packument(args.registry, args.package)
        if not isinstance(packument, dict):
            raise ValueError("packument is not a JSON object")
    except Exception as exc:  # network/parse failure: one attempt, no retry
        short = " ".join(str(exc).split())[:160] or exc.__class__.__name__
        print(
            json.dumps({"error": "fetch-failed: %s" % short}, separators=(",", ":")),
            file=sys.stderr,
        )
        return 1

    versions = packument.get("versions")
    if not isinstance(versions, dict):
        versions = {}
    time_map = packument.get("time")
    if not isinstance(time_map, dict):
        time_map = {}

    checked_at = utc_now_iso()

    current = set(versions.keys())
    historical = set(time_map.keys()) - {"created", "modified"}
    retracted = sorted(historical - current)

    prior_shasums = state["shasums"]

    def shasum_for(version):
        entry = versions.get(version)
        if not isinstance(entry, dict):
            return None
        dist = entry.get("dist")
        if not isinstance(dist, dict):
            return None
        return dist.get("shasum")

    altered = []
    for version in sorted(current):
        if version not in prior_shasums:
            continue
        old_shasum = prior_shasums[version]
        new_shasum = shasum_for(version)
        if old_shasum != new_shasum:
            altered.append(
                {
                    "version": version,
                    "old_shasum": old_shasum,
                    "new_shasum": new_shasum,
                }
            )

    new_versions = sorted(v for v in current if v not in prior_shasums)

    report = {
        "package": args.package,
        "checked_at": checked_at,
        "current_versions": len(current),
        "retracted": [
            {"version": version, "published": time_map.get(version)}
            for version in retracted
        ],
        "altered": altered,
        "new_versions": [
            {"version": version} for version in new_versions[:NEW_VERSION_LIMIT]
        ],
    }

    new_state = {
        "shasums": {version: shasum_for(version) for version in sorted(current)},
        "last_seen": {
            version: time_map[version]
            for version in sorted(current)
            if version in time_map
        },
    }

    with open(args.state, "w", encoding="utf-8") as handle:
        json.dump(new_state, handle, indent=2, sort_keys=True)
        handle.write("\n")

    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
        handle.write("\n")

    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
