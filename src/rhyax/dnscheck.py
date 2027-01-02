"""Zero-dependency DNS CNAME-chain lookup and CNAME cloak verdicts.

A-record queries are built in wire format and sent over UDP to the system resolver
(the first ``nameserver`` in ``/etc/resolv.conf``, falling back to 8.8.8.8). Responses
are parsed with compression-pointer awareness to recover the CNAME chain. Nothing
touches the network at import time.
"""

import random
import socket
import struct

NEUTRAL_CDNS = (
    "cloudfront.net",
    "akamai.net",
    "akamaiedge.net",
    "akamaized.net",
    "fastly.net",
    "edgekey.net",
    "azureedge.net",
    "cloudflare.net",
    "googleapis.com",
    "googlevideo.com",
)

_RESOLV_CONF = "/etc/resolv.conf"
_FALLBACK_NAMESERVER = "8.8.8.8"
_DNS_PORT = 53
_MAX_RESPONSE = 512
_TYPE_CNAME = 5


def _encode_name(name: str) -> bytes | None:
    """Encode a dotted host name into DNS wire format, or None when invalid."""
    labels = name.rstrip(".").split(".")
    if not labels or any(not label for label in labels):
        return None
    encoded = bytearray()
    for label in labels:
        try:
            raw = label.encode("ascii")
        except UnicodeEncodeError:
            return None
        if len(raw) > 63:
            return None
        encoded.append(len(raw))
        encoded.extend(raw)
    encoded.append(0)
    if len(encoded) > 255:
        return None
    return bytes(encoded)


def _system_nameserver() -> str:
    """Return the first nameserver from /etc/resolv.conf, or the fallback."""
    try:
        with open(_RESOLV_CONF, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                fields = line.split()
                if len(fields) >= 2 and fields[0] == "nameserver":
                    return fields[1]
    except OSError:
        pass
    return _FALLBACK_NAMESERVER


def query_dns(
    name: str,
    qtype: int = 1,
    server: str | None = None,
    timeout: float = 3.0,
) -> bytes | None:
    """Send one UDP DNS query for ``name`` and return the raw response, or None."""
    try:
        qname = _encode_name(name)
        if qname is None:
            return None
        txid = random.getrandbits(16)
        header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
        question = qname + struct.pack("!HH", qtype, 1)
        target = server or _system_nameserver()
        family = socket.AF_INET6 if ":" in target else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(header + question, (target, _DNS_PORT))
            response = sock.recv(_MAX_RESPONSE)
        if len(response) < 12:
            return None
        (response_id,) = struct.unpack("!H", response[:2])
        if response_id != txid:
            return None
        return response
    except (OSError, ValueError, UnicodeError, struct.error):
        return None


def _read_name(data: bytes, offset: int) -> tuple[str | None, int]:
    """Read a possibly-compressed DNS name; return (name, end offset).

    On malformed data returns (None, offset). The end offset is the position just
    past the name in the original stream, even when a compression pointer was followed.
    """
    labels: list[str] = []
    seen: set[int] = set()
    total = 0
    current = offset
    end: int | None = None
    while True:
        if current >= len(data) or current in seen:
            return None, offset
        seen.add(current)
        length = data[current]
        if length == 0:
            return ".".join(labels), (end if end is not None else current + 1)
        if (length & 0xC0) == 0xC0:
            if current + 1 >= len(data):
                return None, offset
            pointer = ((length & 0x3F) << 8) | data[current + 1]
            if pointer >= len(data):
                return None, offset
            if end is None:
                end = current + 2
            current = pointer
            continue
        if length & 0xC0:
            return None, offset
        current += 1
        if current + length > len(data):
            return None, offset
        try:
            label = data[current:current + length].decode("ascii")
        except UnicodeDecodeError:
            return None, offset
        total += length + 1
        if total + 1 > 255:
            return None, offset
        labels.append(label)
        current += length


def parse_cnames(response: bytes) -> list[str]:
    """Extract the CNAME target chain from a DNS response in order.

    Malformed packets stop parsing cleanly and return the chain collected so far.
    """
    chain: list[str] = []
    if len(response) < 12:
        return chain
    (qdcount,) = struct.unpack("!H", response[4:6])
    offset = 12
    for _ in range(qdcount):
        qname, next_offset = _read_name(response, offset)
        if qname is None:
            return chain
        offset = next_offset + 4
        if offset > len(response):
            return chain
    while offset < len(response):
        rname, next_offset = _read_name(response, offset)
        if rname is None or next_offset + 10 > len(response):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack(
            "!HHIH", response[next_offset:next_offset + 10]
        )
        rdata_start = next_offset + 10
        rdata_end = rdata_start + rdlength
        if rdata_end > len(response):
            break
        if rtype == _TYPE_CNAME:
            cname, name_end = _read_name(response, rdata_start)
            if cname is None or name_end > rdata_end:
                break
            if cname:
                chain.append(cname)
        offset = rdata_end
    return chain


def resolve_chain(host: str) -> list[str]:
    """Resolve ``host`` with a single A query and return its CNAME chain."""
    response = query_dns(host)
    if response is None:
        return []
    return parse_cnames(response)


def registrable(host: str) -> str:
    """Return the lowercased last two labels of ``host`` (or the only label)."""
    labels = [label for label in host.rstrip(".").lower().split(".") if label]
    if not labels:
        return ""
    return ".".join(labels[-2:])


def cloak_verdict(host: str, chain: list[str]) -> str:
    """Classify a CNAME chain as ``ok``, ``neutral-cdn``, or ``cloaked``."""
    if not chain:
        return "ok"
    host_domain = registrable(host)
    neutral = False
    for hop in chain:
        domain = registrable(hop)
        if domain == host_domain:
            continue
        if domain in NEUTRAL_CDNS:
            neutral = True
            continue
        return "cloaked"
    return "neutral-cdn" if neutral else "ok"


__all__ = [
    "NEUTRAL_CDNS",
    "cloak_verdict",
    "parse_cnames",
    "query_dns",
    "registrable",
    "resolve_chain",
]
