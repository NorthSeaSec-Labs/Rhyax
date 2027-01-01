"""Static extractor for the CI detection loop (maintenance loop).

Scans one artifact — a flat ELF/AOT binary or a .deb package — for the patterns derived
from the register itself (endpoint hosts/paths, identifiers, switches) plus the
``tengu_*`` token aggregate and version strings. Pure functions, deterministic,
standard library only, no store, no execution, no network. Output is the machine-readable
scan record the release diff consumes.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import tarfile
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

_CHUNK_SIZE = 1024 * 1024
_OVERLAP = 1024
_AR_MAGIC = b"!<arch>\n"
_AR_HEADER_SIZE = 60
_CONTROL_MEMBER = "control.tar.xz"
_DATA_MEMBER = "data.tar.xz"
_TENGU_TOKEN = re.compile(rb"tengu_[A-Za-z0-9_]+")
_VERSION_RE = re.compile(rb"2\.\d+\.\d+")
_ASAR_MEMBERS = (
    "./usr/lib/claude-desktop/resources/app.asar",
    "./usr/lib/claude-desktop/resources/ion-dist.asar",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _compile_pattern(value: str) -> re.Pattern[bytes]:
    """Compile a register value to a byte pattern; fall back to a literal when needed."""
    try:
        return re.compile(value.encode())
    except re.error:
        return re.compile(re.escape(value.encode()))


def patterns_from_register(data_dir: Path) -> list[tuple[str, re.Pattern[bytes]]]:
    """(name, pattern) per register value, deduped by value, in stable order."""
    seen: dict[str, str] = {}
    for path in sorted(data_dir.glob("*.json")):
        raw = json.loads(path.read_text())
        for entry in raw.get("entries", []):
            category = entry.get("category")
            if category not in ("endpoint", "identifier", "switch"):
                continue
            value = str(entry["value"])
            host = entry.get("host")
            seen.setdefault(value, value)
            if isinstance(host, str) and host:
                seen.setdefault(host, host)
    ordered = sorted(seen.items())
    return [(name, _compile_pattern(value)) for name, value in ordered]


def _scan_stream(
    path: Path,
    entries: list[tuple[str, re.Pattern[bytes]]],
) -> dict[str, tuple[int, int | None]]:
    """Count non-overlapping matches per pattern over the whole file, streamed."""
    counts: dict[str, int] = {name: 0 for name, _ in entries}
    firsts: dict[str, int | None] = {name: None for name, _ in entries}
    carry = b""
    chunk_offset = 0
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(_CHUNK_SIZE)
            if not chunk:
                break
            window = carry + chunk
            exclusive = len(carry)
            window_offset = chunk_offset - exclusive
            for name, pattern in entries:
                for match in pattern.finditer(window):
                    start, end = match.span()
                    if start >= exclusive or end > exclusive:
                        counts[name] += 1
                        if firsts[name] is None:
                            firsts[name] = window_offset + start
            carry = chunk[-_OVERLAP:]
            chunk_offset += len(chunk)
    return {name: (counts[name], firsts[name]) for name, _ in entries}


def _scan_bytes(data: bytes, patterns: list[re.Pattern[bytes]]) -> list[int]:
    return [len(pattern.findall(data)) for pattern in patterns]


def _member_spans(path: Path) -> list[tuple[str, int, int]]:
    spans: list[tuple[str, int, int]] = []
    with path.open("rb") as stream:
        magic = stream.read(len(_AR_MAGIC))
        if magic != _AR_MAGIC:
            raise ValueError(f"not an ar archive (bad magic): {path}")
        offset = len(_AR_MAGIC)
        while True:
            stream.seek(offset)
            header = stream.read(_AR_HEADER_SIZE)
            if not header:
                break
            if len(header) != _AR_HEADER_SIZE or header[-2:] != b"`\n":
                raise ValueError(f"bad ar member header at offset {offset}: {path}")
            raw_name = header[:16].decode("ascii").rstrip()
            name = raw_name.removesuffix("/")
            size = int(header[48:58].decode("ascii").strip())
            spans.append((name, offset + _AR_HEADER_SIZE, size))
            offset += _AR_HEADER_SIZE + size + (size % 2)
    return spans


def _member_bytes(path: Path, member_name: str) -> bytes:
    for name, offset, size in _member_spans(path):
        if name == member_name:
            with path.open("rb") as stream:
                stream.seek(offset)
                data = stream.read(size)
            if len(data) != size:
                raise ValueError(f"ar member {member_name!r} truncated in {path}")
            return data
    raise ValueError(f"ar member {member_name!r} not found in {path}")


def _read_control(path: Path) -> dict[str, str]:
    with tarfile.open(
        fileobj=io.BytesIO(_member_bytes(path, _CONTROL_MEMBER)), mode="r:xz"
    ) as tar:
        for member in tar:
            if member.name.endswith("control") and member.isfile():
                source = tar.extractfile(member)
                if source is None:
                    continue
                text = source.read().decode("utf-8")
                break
        else:
            raise ValueError(f"no control member found in {_CONTROL_MEMBER} of {path}")
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields[key.strip()] = value.strip()
    return fields


def _extract_asar_members(path: Path, workdir: Path) -> list[Path]:
    written: list[Path] = []
    with tarfile.open(
        fileobj=io.BytesIO(_member_bytes(path, _DATA_MEMBER)), mode="r:xz"
    ) as tar:
        for member in tar:
            name = member.name.removeprefix("./")
            if member.name not in _ASAR_MEMBERS or not member.isfile():
                continue
            source = tar.extractfile(member)
            if source is None:
                continue
            target = workdir / Path(name).name
            with target.open("wb") as sink:
                while chunk := source.read(_CHUNK_SIZE):
                    sink.write(chunk)
            written.append(target)
    return written


def scan_artifact(
    artifact: Path,
    data_dir: Path,
) -> dict[str, Any]:
    """Scan one artifact (flat file or .deb) and return the scan record."""
    digest = sha256_file(artifact)
    entries = patterns_from_register(data_dir)
    names = [name for name, _pattern in entries]
    patterns = [pattern for _name, pattern in entries]

    marker_counts: dict[str, int] = {}
    tengu_tokens = 0
    version_hits: dict[str, int] = {}
    control: dict[str, str] = {}

    def consume(data: bytes, label: str) -> None:
        nonlocal tengu_tokens
        counts = _scan_bytes(data, patterns)
        for name, count in zip(names, counts):
            if count:
                marker_counts[f"{label}:{name}"] = marker_counts.get(f"{label}:{name}", 0) + count
        tengu_tokens += len(_TENGU_TOKEN.findall(data))
        for version, count in Counter(
            match.decode("ascii") for match in _VERSION_RE.findall(data)
        ).items():
            version_hits[version] = version_hits.get(version, 0) + count

    is_deb = artifact.name.endswith(".deb")
    if not is_deb:
        try:
            is_deb = bool(_member_spans(artifact))
        except ValueError:
            is_deb = False
    if is_deb:
        with tempfile.TemporaryDirectory(prefix="rhyax-extract-") as tmp:
            workdir = Path(tmp)
            for asar_path in _extract_asar_members(artifact, workdir):
                consume(asar_path.read_bytes(), asar_path.name)
            control = _read_control(artifact)
    else:
        results = _scan_stream(artifact, entries)
        for name, (count, first_offset) in results.items():
            if count:
                marker_counts[name] = count
        with artifact.open("rb") as handle:
            while chunk := handle.read(_CHUNK_SIZE):
                tengu_tokens += len(_TENGU_TOKEN.findall(chunk))
                for version, count in Counter(
                    match.decode("ascii") for match in _VERSION_RE.findall(chunk)
                ).items():
                    version_hits[version] = version_hits.get(version, 0) + count

    return {
        "artifact_sha256": digest,
        "artifact": artifact.name,
        "marker_counts": dict(sorted(marker_counts.items())),
        "tengu_tokens": tengu_tokens,
        "version_occurrences": dict(sorted(version_hits.items())),
        "control": control,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scan an artifact for register-derived patterns (CI detection loop)"
    )
    parser.add_argument("--artifact", type=Path, required=True, help="ELF/AOT binary or .deb")
    parser.add_argument("--data", type=Path, default=Path("data/register"))
    args = parser.parse_args()
    try:
        record = scan_artifact(args.artifact, args.data)
    except ValueError as error:
        print(f"extract: error: {error}", file=sys.stderr)
        return 1
    print(json.dumps(record, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
