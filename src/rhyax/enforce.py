"""Enforcing proxy (the proxy layer).

A local TLS-intercepting proxy that applies the compiled rules to the observed
client's traffic: telemetry paths are stubbed (``200`` + response template, never
forwarded), scrub-listed header fields are removed from forwarded requests, hosts on
the blocklist are dropped, and functional traffic is forwarded untouched. Every flow
is recorded with its outcome; counters provide the machine-readable measurement the
external monitoring consumes (``stubbed / scrubbed / blocked / forwarded / leaked``).

Default unknown-traffic policy is allow + report (safe fallback); ``strict``
drops unknown flows. The ``leaked`` counter stays zero in-proxy by construction — the
proxy only sees what it sees; real leakage is measured externally
monitoring (tcpdump on the testbed). No body-field scrubbing in this build: the seed
scrub rules are empty by design (defaults established by measured testing).

The interception core (CONNECT handling, TLS with per-run leaf certificates, request
head parsing, relay) is the design verified during the research phase.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import socket
import ssl
import threading
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from rhyax.ca import PerRunCa, issue_leaf
from rhyax.rules import RuleSet

__all__ = ["EnforcingProxy", "FlowOutcome"]

_READ_TIMEOUT = 10.0
_HEAD_LIMIT = 64 * 1024
_CHUNK_SIZE = 64 * 1024
_ACCEPT_POLL = 1.0
_CONNECT_OK = b"HTTP/1.1 200 Connection Established\r\n\r\n"
_BODY_SCRUB_CAP = 1024 * 1024

_logger = logging.getLogger(__name__)

ACTIONS = ("stubbed", "scrubbed", "blocked", "forwarded", "leaked")


@dataclass(frozen=True)
class FlowOutcome:
    """One observed flow and what the proxy did with it."""

    scheme: str
    method: str
    host: str
    port: int
    path: str
    status: int | None
    action: str
    detail: str
    unclassified: bool = False


class _SocketReader:
    """Buffered raw-byte reader over one socket (surplus kept for pipelining)."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._buffer = bytearray()

    def read_head(self, limit: int) -> bytes | None:
        while True:
            idx = self._buffer.find(b"\r\n\r\n")
            if idx >= 0:
                head = bytes(self._buffer[: idx + 4])
                del self._buffer[: idx + 4]
                return head
            if len(self._buffer) > limit:
                raise ValueError(f"request head exceeds {limit} bytes")
            chunk = self._sock.recv(_CHUNK_SIZE)
            if not chunk:
                if not self._buffer:
                    return None
                head = bytes(self._buffer)
                self._buffer.clear()
                return head
            self._buffer.extend(chunk)

    def read_line(self, limit: int) -> bytes | None:
        while True:
            idx = self._buffer.find(b"\n")
            if idx >= 0:
                line = bytes(self._buffer[:idx])
                del self._buffer[: idx + 1]
                if line.endswith(b"\r"):
                    line = line[:-1]
                return line
            if len(self._buffer) > limit:
                raise ValueError(f"line exceeds {limit} bytes")
            chunk = self._sock.recv(_CHUNK_SIZE)
            if not chunk:
                if not self._buffer:
                    return None
                line = bytes(self._buffer)
                self._buffer.clear()
                return line
            self._buffer.extend(chunk)

    def read_exact(self, count: int) -> bytes:
        while len(self._buffer) < count:
            chunk = self._sock.recv(min(_CHUNK_SIZE, count - len(self._buffer)))
            if not chunk:
                raise EOFError("client closed inside request body")
            self._buffer.extend(chunk)
        data = bytes(self._buffer[:count])
        del self._buffer[:count]
        return data


def _parse_authority(authority: bytes, default_port: int) -> tuple[str, int] | None:
    text = authority.decode("ascii", "replace").strip()
    if not text:
        return None
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            return None
        host = text[1:end]
        rest = text[end + 1 :]
        if rest.startswith(":"):
            try:
                return host, int(rest[1:])
            except ValueError:
                return None
        if rest:
            return None
        return host, default_port
    host, sep, port_text = text.rpartition(":")
    if not sep:
        return text, default_port
    if not host:
        return None
    try:
        return host, int(port_text)
    except ValueError:
        return None


def _path_from_target(target: bytes) -> str:
    if target == b"*":
        return "*"
    from urllib.parse import urlsplit

    if target.startswith((b"http://", b"https://")):
        split = urlsplit(target.decode("latin-1"))
        path = split.path or "/"
        if split.query:
            path = f"{path}?{split.query}"
        return path
    return target.decode("latin-1")


def _plain_authority(target: bytes, head: bytes) -> tuple[str, int] | None:
    from urllib.parse import urlsplit

    if target.startswith((b"http://", b"https://")):
        split = urlsplit(target.decode("latin-1"))
        if not split.netloc:
            return None
        default_port = 443 if target.startswith(b"https://") else 80
        netloc = split.netloc.rsplit("@", 1)[-1]
        return _parse_authority(netloc.encode("latin-1"), default_port)
    for line in head.split(b"\r\n")[1:]:
        name, sep, value = line.partition(b":")
        if sep and name.strip().lower() == b"host":
            return _parse_authority(value.strip(), 80)
    return None


def _parse_request_head(
    head: bytes,
) -> tuple[str, bytes, str, int | None, bool] | None:
    lines = head.split(b"\r\n")
    if lines and lines[-1] == b"":
        lines.pop()
    if not lines:
        return None
    parts = lines[0].split(b" ", 2)
    if len(parts) != 3:
        return None
    method = parts[0].decode("ascii", "replace")
    target = parts[1]
    path = _path_from_target(target)
    content_length: int | None = None
    chunked = False
    for line in lines[1:]:
        name, sep, value = line.partition(b":")
        if not sep:
            continue
        lower = name.strip().lower()
        if lower == b"content-length":
            try:
                content_length = int(value.strip())
            except ValueError:
                content_length = None
        elif lower == b"transfer-encoding" and b"chunked" in value.lower():
            chunked = True
    return method, target, path, content_length, chunked


def _parse_status(status_line: bytes) -> int | None:
    parts = status_line.split(b" ", 2)
    if len(parts) >= 2 and parts[1].isdigit():
        return int(parts[1])
    return None


def _slug(hostname: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", hostname) or "host"


def _scrub_head(head: bytes, scrub_names: tuple[str, ...]) -> bytes:
    """Remove scrub-listed header lines from a request head (framing untouched)."""
    lowered = tuple(name.lower().encode() for name in scrub_names)
    kept: list[bytes] = []
    for line in head.split(b"\r\n"):
        name, sep, _value = line.partition(b":")
        if sep and name.strip().lower() in lowered:
            continue
        kept.append(line)
    return b"\r\n".join(kept)


def _spoof_value(original: object) -> object:
    """A format-plausible synthetic replacement for a scrubbed field."""
    if isinstance(original, str):
        if re.fullmatch(r"[0-9a-f]{64}", original):
            return secrets.token_hex(32)
        if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", original):
            return str(uuid.uuid4())
    return ""


def _scrub_json_body(body: bytes, rules: list[dict[str, Any]]) -> bytes | None:
    """Apply body scrub rules to a JSON body; None when the body is not JSON."""
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict):
        return None

    def apply_path(node: Any, parts: list[str], action: str) -> None:
        if not parts:
            return
        head, *rest = parts
        if isinstance(node, dict) and head in node:
            if rest:
                apply_path(node[head], rest, action)
            elif action == "scrub-field":
                del node[head]
            else:  # spoof
                node[head] = _spoof_value(node[head])

    for rule in rules:
        field = str(rule.get("field", ""))
        if not field:
            continue
        apply_path(data, field.split("."), str(rule.get("action", "scrub-field")))
    return json.dumps(data, separators=(",", ":")).encode()


def _rewrite_content_length(head: bytes, new_length: int) -> bytes:
    """Replace the Content-Length header line with ``new_length``."""
    lines: list[bytes] = []
    for line in head.split(b"\r\n"):
        name, sep, _value = line.partition(b":")
        if sep and name.strip().lower() == b"content-length":
            lines.append(f"Content-Length: {new_length}".encode())
            continue
        lines.append(line)
    return b"\r\n".join(lines)


def _rechunk(body: bytes) -> bytes:
    """Encode ``body`` as a single chunk plus the terminating zero chunk."""
    if not body:
        return b"0\r\n\r\n"
    return f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"


def _absolute_form_head(head: bytes, host: str, port: int) -> bytes:
    """Rewrite the request line to absolute-form for an upstream http proxy."""
    lines = head.split(b"\r\n")
    if lines and b" " in lines[0]:
        method, target, version = lines[0].split(b" ", 2)
        if not target.startswith(b"http://"):
            lines[0] = b" ".join(
                (method, f"http://{host}:{port}".encode() + target, version)
            )
    return b"\r\n".join(lines)


class EnforcingProxy:
    """Metadata-recording, rule-enforcing proxy bound to 127.0.0.1."""

    def __init__(
        self,
        ca: PerRunCa,
        directory: Path,
        rules: RuleSet,
        *,
        strict: bool = False,
        scrub_headers: tuple[str, ...] = (),
        upstream_proxy: tuple[str, int] | None = None,
    ) -> None:
        self._ca = ca
        self._directory = directory
        self._directory.mkdir(parents=True, exist_ok=True)
        self._rules = rules
        self._strict = strict
        self._scrub_headers = scrub_headers
        self._upstream_proxy = upstream_proxy
        self._lock = threading.Lock()
        self._flows_lock = threading.Lock()
        self._cert_lock = threading.Lock()
        self._listener: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._stopped = False
        self._clients: set[socket.socket] = set()
        self._flows: list[FlowOutcome] = []
        self._certs: dict[str, tuple[Path, Path]] = {}
        self._upstream_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._upstream_context.check_hostname = False
        self._upstream_context.verify_mode = ssl.CERT_NONE

    # -- lifecycle ---------------------------------------------------------

    def start(self, port: int | None = None) -> int:
        with self._lock:
            if self._listener is not None:
                raise RuntimeError("proxy already started")
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port if port is not None else 0))
        listener.listen(128)
        listener.settimeout(_ACCEPT_POLL)
        with self._lock:
            self._stopped = False
            self._listener = listener
            self._accept_thread = threading.Thread(
                target=self._accept_loop, name="rhyax-enforce-accept", daemon=True
            )
            self._accept_thread.start()
        return int(listener.getsockname()[1])

    def stop(self) -> None:
        with self._lock:
            if self._stopped and self._listener is None:
                return
            self._stopped = True
            listener = self._listener
            self._listener = None
            clients = list(self._clients)
            self._clients.clear()
            thread = self._accept_thread
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        for client in clients:
            try:
                client.close()
            except OSError:
                pass
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5)

    def flows(self) -> list[FlowOutcome]:
        with self._flows_lock:
            return list(self._flows)

    def counters(self) -> dict[str, int]:
        result = {action: 0 for action in ACTIONS}
        for flow in self.flows():
            result[flow.action] += 1
        result["flows"] = sum(result[action] for action in ACTIONS)
        return result

    # -- rule matching -----------------------------------------------------

    def _match_stub(self, host: str, path: str) -> dict[str, Any] | None:
        for rule in self._rules.path_rules:
            rule_host = str(rule.get("host", ""))
            if rule_host and host != rule_host and not host.endswith("." + rule_host):
                continue
            pattern = re.sub(r"\\(.)", r"\1", str(rule.get("path", "")))
            if pattern in path:
                return rule
        return None

    def _match_allow(self, host: str, path: str) -> bool:
        for rule in self._rules.allow_rules:
            rule_host = str(rule.get("host", ""))
            if rule_host and host != rule_host and not host.endswith("." + rule_host):
                continue
            pattern = re.sub(r"\\(.)", r"\1", str(rule.get("path", "")))
            if pattern in path:
                return True
        return False

    def _host_blocked(self, host: str) -> bool:
        return any(
            host == entry or host.endswith("." + entry)
            for entry in self._rules.hosts_blocklist
        )

    # -- connection handling ------------------------------------------------

    def _accept_loop(self) -> None:
        while True:
            with self._lock:
                if self._stopped:
                    return
                listener = self._listener
            if listener is None:
                return
            try:
                client_sock, _address = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                with self._lock:
                    if self._stopped:
                        return
                _logger.exception("accept failed")
                continue
            with self._lock:
                if self._stopped:
                    client_sock.close()
                    return
                self._clients.add(client_sock)
            threading.Thread(
                target=self._handle_connection,
                args=(client_sock,),
                name="rhyax-enforce-conn",
                daemon=True,
            ).start()

    def _handle_connection(self, client_sock: socket.socket) -> None:
        try:
            client_sock.settimeout(_READ_TIMEOUT)
            reader = _SocketReader(client_sock)
            try:
                head = reader.read_head(_HEAD_LIMIT)
            except TimeoutError:
                return
            if head is None:
                return
            parts = head.split(b"\r\n", 1)[0].split(b" ", 2)
            if len(parts) != 3:
                return
            method, target, _version = parts
            if method.upper() == b"CONNECT":
                authority = _parse_authority(target, 443)
                if authority is None:
                    return
                host, port = authority
                client_sock.sendall(_CONNECT_OK)
                tls_sock = self._wrap_client_tls(client_sock, host)
                self._request_loop(tls_sock, _SocketReader(tls_sock), "https", (host, port), None)
            else:
                self._request_loop(client_sock, reader, "http", None, head)
        except Exception:
            _logger.exception("connection to the proxy failed")
        finally:
            with self._lock:
                self._clients.discard(client_sock)
            try:
                client_sock.close()
            except OSError:
                pass

    def _request_loop(
        self,
        client_sock: socket.socket,
        reader: _SocketReader,
        scheme: str,
        fixed_authority: tuple[str, int] | None,
        first_head: bytes | None,
    ) -> None:
        try:
            head = first_head if first_head is not None else reader.read_head(_HEAD_LIMIT)
        except TimeoutError:
            return
        while head is not None:
            parsed = _parse_request_head(head)
            if parsed is None:
                return
            method, _target, path, content_length, chunked = parsed
            if fixed_authority is None:
                authority = _plain_authority(_target, head)
                if authority is None:
                    return
                host, port = authority
            else:
                host, port = fixed_authority

            if self._host_blocked(host):
                self._record("blocked", scheme, method, host, port, path, None,
                             "host on the telemetry blocklist")
            else:
                stub = self._match_stub(host, path)
                if stub is not None:
                    self._stub_request(client_sock, reader, scheme, method, host, port,
                                       path, stub, content_length, chunked)
                elif self._strict and not self._match_allow(host, path):
                    self._record("blocked", scheme, method, host, port, path, None,
                                 "unknown host/path in strict mode")
                    return
                else:
                    self._forward_request(client_sock, reader, scheme, method, host, port,
                                          path, head, content_length, chunked)
            try:
                head = reader.read_head(_HEAD_LIMIT)
            except TimeoutError:
                return

    def _stub_request(
        self,
        client_sock: socket.socket,
        reader: _SocketReader,
        scheme: str,
        method: str,
        host: str,
        port: int,
        path: str,
        rule: dict[str, Any],
        content_length: int | None,
        chunked: bool,
    ) -> None:
        # Drain the request body (never forwarded), then answer from the template.
        if chunked:
            while True:
                size_line = reader.read_line(_HEAD_LIMIT)
                if size_line is None or size_line in (b"", b"0"):
                    break
                try:
                    size = int(size_line.split(b";", 1)[0].strip(), 16)
                except ValueError:
                    break
                reader.read_exact(size)
                reader.read_line(_HEAD_LIMIT)  # trailing CRLF handled by read_exact+line
        elif content_length:
            try:
                reader.read_exact(content_length)
            except EOFError:
                pass
        template = rule.get("response_template") or {}
        status = int(template.get("status", 200))
        content_type = template.get("content_type")
        body = template.get("body")
        if body is None:
            body = ""
        payload = body.encode() if isinstance(body, str) else body
        reason = "stubbed with template" if rule.get("response_template") else "stubbed (template pending)"
        head_lines = [f"HTTP/1.1 {status} OK".encode()]
        if content_type:
            head_lines.append(f"Content-Type: {content_type}".encode())
        head_lines.append(f"Content-Length: {len(payload)}".encode())
        client_sock.sendall(b"\r\n".join(head_lines) + b"\r\n\r\n" + payload)
        self._record("stubbed", scheme, method, host, port, path, status, reason)

    def _forward_request(
        self,
        client_sock: socket.socket,
        reader: _SocketReader,
        scheme: str,
        method: str,
        host: str,
        port: int,
        path: str,
        head: bytes,
        content_length: int | None,
        chunked: bool,
    ) -> None:
        header_names = tuple(
            str(rule["field"])
            for rule in self._rules.scrub_rules
            if rule.get("location") != "body"
        ) or self._scrub_headers
        body_rules = [
            rule for rule in self._rules.scrub_rules if rule.get("location") == "body"
        ]
        scrubbed_headers = bool(header_names) and _scrub_head(head, header_names) != head
        forward_head = _scrub_head(head, header_names) if header_names else head
        if scheme == "http" and self._upstream_proxy is not None:
            forward_head = _absolute_form_head(forward_head, host, port)
        consumed_body: bytes | None = None
        body_scrubbed = False
        if body_rules:
            raw_body = self._consume_body(reader, content_length, chunked)
            if raw_body is not None and len(raw_body) <= _BODY_SCRUB_CAP:
                scrubbed = _scrub_json_body(raw_body, body_rules)
                body_scrubbed = scrubbed is not None
                consumed_body = scrubbed if scrubbed is not None else raw_body
            elif raw_body is not None:
                consumed_body = raw_body
        try:
            upstream = self._connect_upstream(host, port, scheme)
        except OSError:
            self._record("leaked", scheme, method, host, port, path, None,
                         "upstream connect failed; flow never left")
            return
        status: int | None = None
        try:
            if scheme == "https" and self._upstream_proxy is None:
                upstream = self._upstream_context.wrap_socket(upstream, server_hostname=host)
            elif scheme == "https":
                upstream = self._upstream_context.wrap_socket(upstream, server_hostname=host)
            if consumed_body is not None:
                if chunked:
                    upstream.sendall(forward_head)
                    upstream.sendall(_rechunk(consumed_body))
                else:
                    upstream.sendall(_rewrite_content_length(forward_head, len(consumed_body)))
                    upstream.sendall(consumed_body)
            else:
                upstream.sendall(forward_head)
            if consumed_body is not None:
                pass  # body already sent above
            elif chunked:
                self._relay_chunked_body(reader, upstream)
            elif content_length is not None:
                self._relay_fixed_body(reader, upstream, content_length)
            status = self._relay_response(upstream, client_sock)
        finally:
            try:
                upstream.close()
            except OSError:
                pass
            action = "scrubbed" if (scrubbed_headers or body_scrubbed) else "forwarded"
            detail = (
                "scrubbed fields"
                if scrubbed_headers or body_scrubbed
                else "forwarded untouched"
            )
            self._record(action, scheme, method, host, port, path, status, detail)

    def _connect_upstream(self, host: str, port: int, scheme: str) -> socket.socket:
        """Connect to the target, or tunnel through the configured upstream proxy."""
        if self._upstream_proxy is None:
            return socket.create_connection((host, port), timeout=_READ_TIMEOUT)
        proxy_host, proxy_port = self._upstream_proxy
        upstream = socket.create_connection((proxy_host, proxy_port), timeout=_READ_TIMEOUT)
        if scheme == "https":
            upstream.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
            reader = _SocketReader(upstream)
            response = reader.read_head(_HEAD_LIMIT)
            if response is None or not response.startswith(b"HTTP/1.1 200"):
                upstream.close()
                raise OSError(f"upstream proxy refused CONNECT for {host}:{port}")
            return upstream
        return upstream  # plain http: caller rewrites the request line to absolute form

    def _consume_body(
        self,
        reader: _SocketReader,
        content_length: int | None,
        chunked: bool,
    ) -> bytes | None:
        """Read a full request body up to the scrub cap; None when it must stream."""
        if content_length is not None:
            if content_length > _BODY_SCRUB_CAP:
                return None
            try:
                return reader.read_exact(content_length)
            except EOFError:
                return None
        if chunked:
            buffer = bytearray()
            while True:
                size_line = reader.read_line(_HEAD_LIMIT)
                if size_line is None or size_line == b"":
                    return None
                try:
                    size = int(size_line.split(b";", 1)[0].strip(), 16)
                except ValueError:
                    return None
                if size == 0:
                    while True:
                        trailer = reader.read_line(_HEAD_LIMIT)
                        if trailer is None or not trailer:
                            break
                    break
                if len(buffer) + size > _BODY_SCRUB_CAP:
                    return None
                buffer.extend(reader.read_exact(size))
                reader.read_line(_HEAD_LIMIT)
            return bytes(buffer)
        return b""

    def _relay_fixed_body(self, reader: _SocketReader, upstream: socket.socket, length: int) -> None:
        remaining = length
        while remaining > 0:
            part = reader.read_exact(min(remaining, _CHUNK_SIZE))
            upstream.sendall(part)
            remaining -= len(part)

    def _relay_chunked_body(self, reader: _SocketReader, upstream: socket.socket) -> None:
        while True:
            size_line = reader.read_line(_HEAD_LIMIT)
            if size_line is None:
                raise EOFError("client closed inside chunked request body")
            upstream.sendall(size_line + b"\r\n")
            try:
                size = int(size_line.split(b";", 1)[0].strip(), 16)
            except ValueError:
                raise ValueError("malformed chunk size") from None
            if size == 0:
                while True:
                    trailer = reader.read_line(_HEAD_LIMIT)
                    if trailer is None:
                        raise EOFError("client closed inside chunk trailers")
                    upstream.sendall(trailer + b"\r\n")
                    if not trailer:
                        return
            data = reader.read_exact(size)
            upstream.sendall(data + b"\r\n")

    def _relay_response(self, upstream: socket.socket, client_sock: socket.socket) -> int | None:
        upstream.settimeout(120.0)
        reader = upstream.makefile("rb")
        try:
            status_line = reader.readline(_HEAD_LIMIT)
        except TimeoutError:
            return None
        if not status_line:
            return None
        client_sock.sendall(status_line)
        status = _parse_status(status_line)
        headers: dict[bytes, bytes] = {}
        while True:
            try:
                line = reader.readline(_HEAD_LIMIT)
            except TimeoutError:
                return status
            if not line or line in (b"\r\n", b"\n"):
                break
            name, sep, value = line.partition(b":")
            if sep:
                headers[name.strip().lower()] = value.strip()
            client_sock.sendall(line)
        client_sock.sendall(b"\r\n")

        transfer = headers.get(b"transfer-encoding", b"").lower()
        if b"chunked" in transfer:
            while True:
                try:
                    size_line = reader.readline(_HEAD_LIMIT)
                except TimeoutError:
                    return status
                if not size_line:
                    return status
                client_sock.sendall(size_line)
                try:
                    size = int(size_line.strip().split(b";", 1)[0], 16)
                except ValueError:
                    return status
                if size == 0:
                    while True:
                        try:
                            trailer = reader.readline(_HEAD_LIMIT)
                        except TimeoutError:
                            return status
                        if not trailer:
                            return status
                        client_sock.sendall(trailer)
                        if trailer in (b"\r\n", b"\n"):
                            return status
                remaining = size + 2
                while remaining > 0:
                    try:
                        chunk = reader.read(min(remaining, _CHUNK_SIZE))
                    except TimeoutError:
                        return status
                    if not chunk:
                        return status
                    client_sock.sendall(chunk)
                    remaining -= len(chunk)

        length_value = headers.get(b"content-length")
        if length_value is not None:
            try:
                total = int(length_value)
            except ValueError:
                total = None
            if total is not None:
                remaining = total
                while remaining > 0:
                    try:
                        chunk = reader.read(min(remaining, _CHUNK_SIZE))
                    except TimeoutError:
                        return status
                    if not chunk:
                        break
                    client_sock.sendall(chunk)
                    remaining -= len(chunk)
                return status

        while True:
            try:
                chunk = reader.read(_CHUNK_SIZE)
            except TimeoutError:
                return status
            if not chunk:
                try:
                    client_sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                return status
            client_sock.sendall(chunk)

    def _record(
        self,
        action: str,
        scheme: str,
        method: str,
        host: str,
        port: int,
        path: str,
        status: int | None,
        detail: str,
    ) -> None:
        unclassified = action == "forwarded"
        with self._flows_lock:
            self._flows.append(
                FlowOutcome(
                    scheme=scheme,
                    method=method,
                    host=host,
                    port=port,
                    path=path,
                    status=status,
                    action=action,
                    detail=detail,
                    unclassified=unclassified,
                )
            )

    def _leaf_cert(self, hostname: str) -> tuple[Path, Path]:
        with self._cert_lock:
            cached = self._certs.get(hostname)
            if cached is None:
                cert_dir = self._directory / _slug(hostname)
                cert_dir.mkdir(parents=True, exist_ok=True)
                cached = issue_leaf(self._ca, hostname, cert_dir)
                self._certs[hostname] = cached
            return cached

    def _wrap_client_tls(self, client_sock: socket.socket, hostname: str) -> ssl.SSLSocket:
        cert_path, key_path = self._leaf_cert(hostname)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert_path), str(key_path))
        return context.wrap_socket(client_sock, server_side=True)
