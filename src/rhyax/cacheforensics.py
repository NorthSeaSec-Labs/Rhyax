"""Read request URL keys from Chromium's blockfile HTTP disk cache (v3).

The cache directory holds ``index`` (magic ``0xC103CAC3``, version ``0x30000``),
a hash table of ``CacheAddr`` slots, and ``data_0``..``data_3`` block files where
256-byte ``EntryStore`` records live. Each entry stores its key (the request
URL) inline or at a ``long_key`` address. Only the index table and the keys are
read; response bodies and headers are never touched.

No network access: stdlib plus ``rhyax.share.sanitise_path`` for reporting.

State reporting is privacy-hardened; records are shape-only: field names and type markers, never content values.
"""

from __future__ import annotations

import json
import re
import struct
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import urlsplit, urlunsplit

from rhyax.share import sanitise_path

# --- blockfile (net/disk_cache/blockfile/disk_format.h) ---------------------
INDEX_MAGIC = 0xC103CAC3
BLOCK_MAGIC = 0xC104CAC3
INDEX_VERSION = 0x30000
# sizeof(IndexHeader): 0x100 fixed fields + 112-byte LruData.
INDEX_HEADER_SIZE = 368
# Offset used by descriptions that count LruData as 84 bytes.
SHORT_INDEX_HEADER_SIZE = 0x154
DEFAULT_TABLE_LEN = 0x10000
BLOCK_HEADER_SIZE = 8192
ENTRY_STORE_SIZE = 256
ENTRY_KEY_OFFSET = 96
ADDR_INITIALIZED = 0x80000000
# CacheAddr file type (bits 28-30) -> block size. Type 0 is an external f_ file.
BLOCK_SIZES = {1: 36, 2: 256, 3: 1024, 4: 4096, 5: 8, 6: 104, 7: 48}
MAX_KEY_BYTES = 1 << 16
MAX_READ_BYTES = 1 << 20


class _BlockFiles:
    """Reads blocks out of data_N and external f_###### files, opened once each."""

    def __init__(self, directory: Path) -> None:
        self._directory = directory
        self._handles: dict[str, BinaryIO | None] = {}

    def close(self) -> None:
        for handle in self._handles.values():
            if handle is not None:
                handle.close()
        self._handles.clear()

    def _handle(self, name: str) -> BinaryIO | None:
        if name not in self._handles:
            path = self._directory / name
            try:
                self._handles[name] = path.open("rb") if path.is_file() else None
            except OSError:
                self._handles[name] = None
        return self._handles[name]

    def read(self, address: int, length: int | None = None) -> bytes | None:
        """The bytes at a CacheAddr: ``length`` of them, or the whole block run."""
        if not address & ADDR_INITIALIZED:
            return None
        file_type = (address >> 28) & 0x7
        try:
            if file_type == 0:
                handle = self._handle(f"f_{address & 0x0FFFFFFF:06x}")
                if handle is None:
                    return None
                handle.seek(0)
                return handle.read(length if length is not None else MAX_READ_BYTES)
            block_size = BLOCK_SIZES.get(file_type)
            if block_size is None:
                return None
            num_blocks = ((address >> 24) & 0x3) + 1
            file_number = (address >> 16) & 0xFF
            start_block = address & 0xFFFF
            handle = self._handle(f"data_{file_number}")
            if handle is None:
                return None
            span = num_blocks * block_size
            handle.seek(BLOCK_HEADER_SIZE + start_block * block_size)
            data = handle.read(span)
        except OSError:
            return None
        return data[:length] if length is not None else data


def _table_layout(file_size: int, declared_len: int) -> list[tuple[int, int]]:
    """Table offsets and slot counts consistent with the index file size.

    Chromium's ``sizeof(IndexHeader)`` is 0x170 (0x100 + 112-byte LruData),
    matching the reference parser. Write-ups that count LruData as 84 bytes
    place the table at 0x154, so accept whichever fits the file size.
    """
    table_len = declared_len if declared_len > 0 else DEFAULT_TABLE_LEN
    full_end = INDEX_HEADER_SIZE + 4 * table_len
    short_end = SHORT_INDEX_HEADER_SIZE + 4 * table_len
    if file_size == full_end:
        offsets = (INDEX_HEADER_SIZE,)
    elif file_size == short_end:
        offsets = (SHORT_INDEX_HEADER_SIZE,)
    elif file_size > full_end:
        offsets = (SHORT_INDEX_HEADER_SIZE, INDEX_HEADER_SIZE)
    elif file_size >= short_end:
        offsets = (SHORT_INDEX_HEADER_SIZE,)
    else:
        offsets = (SHORT_INDEX_HEADER_SIZE, INDEX_HEADER_SIZE)
    layout: list[tuple[int, int]] = []
    for offset in offsets:
        available = (file_size - offset) // 4 if file_size > offset else 0
        slots = min(table_len, available)
        if slots > 0:
            layout.append((offset, slots))
    return layout


def _key_url(key: str) -> str | None:
    """Resource URL from a blockfile key (bare URL or ``_dk_`` double key)."""
    text = key.strip()
    if not text:
        return None
    marker = text.find("_dk_")
    if marker < 0:
        return text.split(" ")[-1] or None
    parts = text[marker + 4:].split(" ")
    if parts and parts[0].startswith("cn_"):
        parts[0] = parts[0][3:]
    return parts[-1] if len(parts) >= 2 and parts[-1] else None


def _entry_key_url(entry: bytes, blocks: _BlockFiles) -> tuple[str | None, int, bool]:
    """Return ``(url, next_address, malformed)`` for one EntryStore record."""
    (
        _hash,
        next_address,
        _rankings_node,
        _reuse_count,
        _refetch_count,
        _state,
        _creation_time,
        key_length,
        long_key,
    ) = struct.unpack_from("<IIIiiiQiI", entry, 0)
    if key_length <= 0 or key_length > MAX_KEY_BYTES:
        return None, next_address, True
    if long_key & ADDR_INITIALIZED:
        raw_key = blocks.read(long_key, key_length)
        if raw_key is None or len(raw_key) < key_length:
            return None, next_address, True
    else:
        if ENTRY_KEY_OFFSET + key_length > len(entry):
            return None, next_address, True
        raw_key = entry[ENTRY_KEY_OFFSET:ENTRY_KEY_OFFSET + key_length]
    key = raw_key.split(b"\0", 1)[0].decode("utf-8", "replace")
    url = _key_url(key)
    if url is None or not (url.startswith("http://") or url.startswith("https://")):
        return None, next_address, False
    return url, next_address, False


def extract_urls(cache_dir: str) -> tuple[list[str], int]:
    """Extract http(s) request URL keys from a Chromium disk_cache v3 (blockfile).

    Returns ``(urls, skipped_entries)``: unique URLs in table order, and the
    number of malformed or unreadable entries skipped. Raises FileNotFoundError
    when ``<cache_dir>/index`` is missing and ValueError when it is not a v3
    Chromium blockfile index.
    """
    directory = Path(cache_dir)
    index_path = directory / "index"
    with index_path.open("rb") as handle:
        header = handle.read(0x20)
        if len(header) < 0x20:
            raise ValueError(
                f"{index_path}: not a Chromium disk_cache v3 index "
                "(file too short for the index header)"
            )
        magic, version = struct.unpack_from("<II", header, 0)
        if magic != INDEX_MAGIC:
            raise ValueError(
                f"{index_path}: not a Chromium disk_cache v3 index "
                f"(magic 0x{magic:08X}, expected 0x{INDEX_MAGIC:08X})"
            )
        if version != INDEX_VERSION:
            raise ValueError(
                f"{index_path}: not a Chromium disk_cache v3 index "
                f"(version 0x{version:08X}, expected 0x{INDEX_VERSION:08X})"
            )
        (declared_len,) = struct.unpack_from("<i", header, 0x1C)
        handle.seek(0, 2)
        file_size = handle.tell()

        blocks = _BlockFiles(directory)
        urls: list[str] = []
        seen_urls: set[str] = set()
        seen_addresses: set[int] = set()
        skipped = 0
        try:
            for offset, slots in _table_layout(file_size, declared_len):
                handle.seek(offset)
                table = handle.read(slots * 4)
                if not table:
                    continue
                usable = table[: (len(table) // 4) * 4]
                for (address,) in struct.iter_unpack("<I", usable):
                    if address == 0:
                        continue
                    while address:
                        if not address & ADDR_INITIALIZED:
                            skipped += 1
                            break
                        if address in seen_addresses:
                            break
                        seen_addresses.add(address)
                        entry = blocks.read(address)
                        if entry is None or len(entry) < ENTRY_STORE_SIZE:
                            skipped += 1
                            break
                        url, next_address, malformed = _entry_key_url(entry, blocks)
                        if malformed:
                            skipped += 1
                        elif url is not None and url not in seen_urls:
                            seen_urls.add(url)
                            urls.append(url)
                        address = next_address
        finally:
            blocks.close()
    return urls, skipped


def is_claude_url(url: str, hosts: tuple[str, ...]) -> bool:
    """Whether the URL's host is one of ``hosts`` or a subdomain of one."""
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    if not host:
        return False
    for watched in hosts:
        candidate = watched.lower()
        if candidate and (host == candidate or host.endswith("." + candidate)):
            return True
    return False


def sanitise_url(url: str) -> str:
    """Drop query/fragment and scrub identifying path tokens for reporting."""
    parts = urlsplit(url)
    scrubbed = sanitise_path(parts.path)
    return urlunsplit((parts.scheme, parts.netloc, scrubbed, "", ""))


def report(urls: list[str], hosts: tuple[str, ...]) -> dict:
    """Filter to watched hosts, sanitise, dedupe on host+path, and sort."""
    seen: set[tuple[str, str]] = set()
    unique: list[dict[str, str]] = []
    claude_entries = 0
    for url in urls:
        if not is_claude_url(url, hosts):
            continue
        claude_entries += 1
        clean = sanitise_url(url)
        parts = urlsplit(clean)
        key = (parts.netloc.lower(), parts.path)
        if key in seen:
            continue
        seen.add(key)
        unique.append({"url": clean})
    unique.sort(key=lambda item: item["url"])
    return {"entries": len(urls), "claude_entries": claude_entries, "unique": unique}


_UUID_RE = re.compile(
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
)
_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{24,}")


def iter_state_records(state_dir: str) -> list[dict]:
    """Read typed JSON records from a client's local state directory.

    Sessions live under ``projects/**/*.jsonl`` (one JSON object per line); the
    model catalog lives under ``cache/**/*.json``. Parse failures are skipped and
    counted. Only records carrying a ``type`` field are returned, each with a
    ``_source`` key of ``"session"`` or ``"catalog"``.
    """
    base = Path(state_dir).expanduser()
    records: list[dict] = []
    skipped = 0

    def _add(parsed: Any, source: str) -> None:
        if isinstance(parsed, dict) and "type" in parsed:
            record = dict(parsed)
            record["_source"] = source
            records.append(record)

    projects = base / "projects"
    if projects.is_dir():
        for path in sorted(projects.glob("**/*.jsonl")):
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                skipped += 1
                continue
            for line in text.splitlines():
                if not line.strip():
                    continue
                try:
                    parsed = json.loads(line)
                except (ValueError, TypeError):
                    skipped += 1
                    continue
                _add(parsed, "session")

    catalog = base / "cache"
    if catalog.is_dir():
        for path in sorted(catalog.glob("**/*.json")):
            if not path.is_file():
                continue
            try:
                parsed = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError, TypeError):
                skipped += 1
                continue
            if isinstance(parsed, list):
                for item in parsed:
                    _add(item, "catalog")
            else:
                _add(parsed, "catalog")

    return records


def _scrub_text(value: str) -> str:
    cleaned = _UUID_RE.sub("<uuid>", value)
    return _TOKEN_RE.sub("<id>", cleaned)


def _shape_value(value: Any) -> Any:
    """Project a value onto its type marker, recursively for dicts."""
    if value is None:
        return "<null>"
    if isinstance(value, bool):
        return "<bool>"
    if isinstance(value, (int, float)):
        return "<number>"
    if isinstance(value, str):
        return "<string>"
    if isinstance(value, list):
        return f"<list:{len(value)}>"
    if isinstance(value, dict):
        return {key: _shape_value(item) for key, item in value.items()}
    return f"<{type(value).__name__}>"


def scrub_record(record: dict) -> dict:
    """Return a shape-only projection: field names and type markers only."""
    projected: dict[str, Any] = {}
    for key, value in record.items():
        if key in ("type", "_source"):
            if isinstance(value, str):
                projected[key] = _scrub_text(value)
            else:
                projected[key] = _shape_value(value)
        else:
            projected[key] = _shape_value(value)
    return projected


def state_report(records: list[dict]) -> dict:
    """Summarise scrubbed state records by type with first-seen samples."""
    scrubbed = [scrub_record(record) for record in records]
    counts: dict[str, int] = {}
    samples: dict[str, dict] = {}
    for record in scrubbed:
        if "type" not in record:
            continue
        record_type = record["type"]
        if not isinstance(record_type, str):
            record_type = str(record_type)
        counts[record_type] = counts.get(record_type, 0) + 1
        if record_type not in samples:
            samples[record_type] = record
    by_type = dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))
    return {
        "records": len(scrubbed),
        "by_type": by_type,
        "sample": samples,
    }


__all__ = [
    "extract_urls",
    "is_claude_url",
    "iter_state_records",
    "report",
    "sanitise_url",
    "scrub_record",
    "state_report",
]
