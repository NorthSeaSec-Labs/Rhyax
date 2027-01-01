"""Rule update fetch (rule-artifact interface contract point 3).

Fetch the compiled artifact from a distribution URL, verify it against its
manifest (fail closed), and atomically swap it into the user data directory.
Offline-first: nothing is fetched unless ``update`` is run; a failed update
leaves the working artifact untouched. The bundled artifact is the factory
fallback; updates land in the user data directory.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from rhyax.rules import load_rules

_FETCH_TIMEOUT = 30


@dataclass(frozen=True)
class UpdateResult:
    """Outcome of one update attempt."""

    fetched: bool
    verified: bool
    swapped: bool
    already_current: bool
    from_version: str | None
    to_version: str
    sha256: str
    detail: str


def _download(url: str, target: Path) -> None:
    with urllib.request.urlopen(url, timeout=_FETCH_TIMEOUT) as response:
        with target.open("wb") as handle:
            shutil.copyfileobj(response, handle)


def _parse_dotted(version: str) -> tuple[int, ...]:
    parts = version.split(".")
    if not parts or not all(part.isdigit() for part in parts):
        raise ValueError(f"not a dotted numeric version: {version!r}")
    return tuple(int(part) for part in parts)


def fetch_update(
    base_url: str,
    data_dir: Path,
    *,
    dry_run: bool = False,
) -> UpdateResult:
    """Fetch, verify, and (unless dry-run) atomically install the remote artifact."""
    base = base_url.rstrip("/")
    with tempfile.TemporaryDirectory(prefix="rhyax-update-") as tmp:
        workdir = Path(tmp)
        remote_rules = workdir / "rules.json"
        remote_manifest = workdir / "manifest.json"
        _download(f"{base}/rules.json", remote_rules)
        _download(f"{base}/manifest.json", remote_manifest)

        # Verification is the gate: unverifiable rules are refused before any swap.
        remote = load_rules(remote_rules, remote_manifest)

        current_version: str | None = None
        local_rules = data_dir / "rules.json"
        local_manifest = data_dir / "manifest.json"
        if local_rules.is_file() and local_manifest.is_file():
            try:
                current = load_rules(local_rules, local_manifest)
                current_version = current.data_version
                if current.sha256 == remote.sha256:
                    return UpdateResult(
                        fetched=True,
                        verified=True,
                        swapped=False,
                        already_current=True,
                        from_version=current_version,
                        to_version=remote.data_version,
                        sha256=remote.sha256,
                        detail="local artifact is already current",
                    )
            except ValueError:
                # Unreadable local state: a fresh install overwrites it.
                current_version = None

        try:
            remote_tuple = _parse_dotted(remote.data_version)
            if current_version is not None:
                if remote_tuple < _parse_dotted(current_version):
                    return UpdateResult(
                        fetched=True,
                        verified=True,
                        swapped=False,
                        already_current=False,
                        from_version=current_version,
                        to_version=remote.data_version,
                        sha256=remote.sha256,
                        detail="remote is older than the local artifact; refusing downgrade",
                    )
        except ValueError:
            pass  # non-numeric data versions compare as equal rank; checksum decides

        if dry_run:
            return UpdateResult(
                fetched=True,
                verified=True,
                swapped=False,
                already_current=False,
                from_version=current_version,
                to_version=remote.data_version,
                sha256=remote.sha256,
                detail="dry run: verified, not installed",
            )

        data_dir.mkdir(parents=True, exist_ok=True)
        staged_rules = data_dir / ".rules.json.staged"
        staged_manifest = data_dir / ".manifest.json.staged"
        try:
            shutil.copyfile(remote_rules, staged_rules)
            shutil.copyfile(remote_manifest, staged_manifest)
            os.replace(staged_rules, local_rules)
            os.replace(staged_manifest, local_manifest)
        finally:
            for staged in (staged_rules, staged_manifest):
                staged.unlink(missing_ok=True)

        return UpdateResult(
            fetched=True,
            verified=True,
            swapped=True,
            already_current=False,
            from_version=current_version,
            to_version=remote.data_version,
            sha256=remote.sha256,
            detail="installed",
        )


__all__ = ["UpdateResult", "fetch_update"]
