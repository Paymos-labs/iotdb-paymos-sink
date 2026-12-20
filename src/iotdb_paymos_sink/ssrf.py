"""Zero-dependency SSRF IP guard, DNS-pinned TLS 1.2+ transport, Slowloris deadline socket,
and bounded response decompression for Paymos Merchant API v1.

Security guarantees:
- IPv6 allowlist-first strictly inside Global Unicast ``2000::/3`` minus 9 IANA special-purpose
  subranges (``2001::/32``, ``2001:2::/48``, ``2001:3::/32``, ``2001:10::/28``, ``2001:20::/28``,
  ``2001:30::/28``, ``2001:db8::/32``, ``2002::/16``, ``3fff::/20``).
- Full IPv4 non-global denylist (including ``192.88.99.0/24`` 6to4 relay).
- Rejects IPv6 zone IDs (``%``) and bracketed IPv4 literals (``[1.1.1.1]``, ``[127.0.0.1]``).
- DNS resolved once per attempt; every returned IP is verified BEFORE connecting directly
  to the pinned IP (defeating DNS rebinding).
- Enforces TLS 1.2+ (``CERT_REQUIRED``, ``check_hostname=True``, SNI ``server_hostname``).
- Ignores ``HTTP_PROXY`` / ``HTTPS_PROXY`` / ``NO_PROXY`` environment variables unconditionally
  (uses direct stdlib ``http.client`` sockets with zero proxy routing).
- Zero redirects, monotonic wall-clock Slowloris deadline across every socket operation,
  and ``<= 1 MiB`` bounded raw and decompressed reads.
"""

from __future__ import annotations

import http.client
import io
import ipaddress
import re
import socket
import ssl
import zlib
from collections.abc import Callable
from typing import Any

from .problem import PaymosNetworkError, build_problem_details
from .redactor import contains_control_char, contains_lone_surrogate

__all__ = (
    "DENIED_IPV4_NETWORKS",
    "DENIED_IPV6_SPECIAL_SUBRANGES",
    "IPV6_GLOBAL_UNICAST",
    "DeadlineSocket",
    "PinnedHTTPConnection",
    "PinnedHTTPSConnection",
    "build_default_ssl_context",
    "connect_pinned_socket",
    "is_disallowed_ip",
    "read_bounded_response",
    "validate_resolved_ip",
)

_STREAM_CHUNK_BYTES = 8192
_BRACKETED_IPV4_RE = re.compile(r"^\[[0-9.]+\]\Z", re.ASCII)

# Full IPv4 non-global / special-purpose denylist (including 192.88.99.0/24).
DENIED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)

# Allowlist-first IPv6 Global Unicast range minus 9 IANA special-purpose subranges.
IPV6_GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")
DENIED_IPV6_SPECIAL_SUBRANGES: tuple[ipaddress.IPv6Network, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "2001::/32",
        "2001:2::/48",
        "2001:3::/32",
        "2001:10::/28",
        "2001:20::/28",
        "2001:30::/28",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
    )
)


def _network_error(code: str, detail: str, status: int = 502) -> PaymosNetworkError:
    return PaymosNetworkError(build_problem_details(status, code=code, detail=detail))


def build_default_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def is_disallowed_ip(ip_text: str) -> bool:
    """Return ``True`` if ``ip_text`` is NOT a globally routable public IP address."""
    if not isinstance(ip_text, str) or not ip_text:
        return True
    if (
        "%" in ip_text
        or any(ch.isspace() for ch in ip_text)
        or contains_control_char(ip_text)
        or contains_lone_surrogate(ip_text)
    ):
        return True
    if _BRACKETED_IPV4_RE.fullmatch(ip_text):
        return True
    candidate = ip_text[1:-1] if (ip_text.startswith("[") and ip_text.endswith("]")) else ip_text
    if ":" not in candidate and ip_text.startswith("["):
        return True
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return True

    if isinstance(ip_obj, ipaddress.IPv4Address):
        for net in DENIED_IPV4_NETWORKS:
            if ip_obj in net:
                return True
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or not ip_obj.is_global
        ):
            return True
        return False

    # Allowlist-first IPv6 Global Unicast check.
    if ip_obj not in IPV6_GLOBAL_UNICAST:
        return True
    for special in DENIED_IPV6_SPECIAL_SUBRANGES:
        if ip_obj in special:
            return True
    if (
        ip_obj.ipv4_mapped is not None
        or ip_obj.sixtofour is not None
        or ip_obj.teredo is not None
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        return True
    return False


def validate_resolved_ip(ip_text: str, *, require_loopback: bool = False) -> None:
    """Validate a DNS-resolved IP address against SSRF pinning rules."""
    if (
        not isinstance(ip_text, str)
        or not ip_text
        or "%" in ip_text
        or _BRACKETED_IPV4_RE.fullmatch(ip_text) is not None
    ):
        raise _network_error("ssrf_blocked", "Resolved host IP address is invalid or contains a zone ID.")
    try:
        ip_obj = ipaddress.ip_address(ip_text)
    except ValueError as exc:
        raise _network_error("ssrf_blocked", "Resolved host address is not a valid IP literal.") from exc

    if require_loopback:
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            raise _network_error("ssrf_blocked", "IPv4-mapped IPv6 addresses are rejected.")
        if not ip_obj.is_loopback:
            raise _network_error("ssrf_blocked", "Loopback transport refused non-loopback resolved IP.")
        return

    if is_disallowed_ip(ip_text):
        raise _network_error(
            "ssrf_blocked",
            "HTTPS transport refused non-global resolved IP address (SSRF protection).",
        )


def connect_pinned_socket(
    host: str,
    port: int,
    *,
    require_loopback: bool,
    overall_deadline: float,
    monotonic: Callable[[], float],
) -> socket.socket:
    """Resolve DNS once, fail-closed validate EVERY candidate IP, and connect directly to pinned IP."""
    rem = overall_deadline - monotonic()
    if rem <= 0.0:
        raise _network_error("request_timeout", "Paymos API request exceeded wall-clock deadline.", status=408)

    try:
        addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise _network_error("dns_error", "DNS resolution failed for Paymos API host.") from exc

    if not addr_infos:
        raise _network_error("dns_error", "DNS resolution returned no addresses for Paymos API host.")

    for _family, _socktype, _proto, _canon, sockaddr in addr_infos:
        validate_resolved_ip(str(sockaddr[0]), require_loopback=require_loopback)

    last_err: OSError | None = None
    for family, socktype, proto, _canon, sockaddr in addr_infos:
        rem = overall_deadline - monotonic()
        if rem <= 0.0:
            raise _network_error("request_timeout", "Paymos API request exceeded wall-clock deadline.", status=408)
        sock: socket.socket | None = None
        try:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(rem)
            sock.connect(sockaddr)
            return sock
        except socket.timeout as exc:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            raise _network_error("request_timeout", "Paymos API socket connection timed out.", status=408) from exc
        except OSError as exc:
            last_err = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            continue

    if last_err is not None:
        raise _network_error("transport_error", "Failed to connect to Paymos API host.") from last_err
    raise _network_error("transport_error", "Unable to connect to Paymos API host.")


class DeadlineSocket:
    """Socket proxy enforcing a strict monotonic wall-clock deadline before EVERY I/O call.

    Implements ``_io_refs`` / ``_incref`` / ``_decref_socketios`` and ``makefile("rb")``
    via ``socket.SocketIO`` so ``http.client`` TLS ``Connection: close`` responses keep
    the underlying TLS socket alive until the buffered response reader closes it.
    """

    def __init__(
        self,
        sock: socket.socket,
        *,
        overall_deadline: float,
        monotonic: Callable[[], float],
    ) -> None:
        self._sock = sock
        self._overall_deadline = overall_deadline
        self._monotonic = monotonic
        self._io_refs: int = 0
        self._closed: bool = False

    def _enforce_deadline(self) -> float:
        rem = self._overall_deadline - self._monotonic()
        if rem <= 0.0:
            raise _network_error(
                "request_timeout",
                "Paymos API request exceeded monotonic wall-clock deadline.",
                status=408,
            )
        self._sock.settimeout(rem)
        return rem

    def recv(self, bufsize: int, flags: int = 0) -> bytes:
        self._enforce_deadline()
        return self._sock.recv(bufsize, flags)

    def recv_into(self, buffer: Any, nbytes: int = 0, flags: int = 0) -> int:
        self._enforce_deadline()
        return self._sock.recv_into(buffer, nbytes, flags)

    def recvfrom(self, bufsize: int, flags: int = 0) -> Any:
        self._enforce_deadline()
        return self._sock.recvfrom(bufsize, flags)

    def recvfrom_into(self, buffer: Any, nbytes: int = 0, flags: int = 0) -> Any:
        self._enforce_deadline()
        return self._sock.recvfrom_into(buffer, nbytes, flags)

    def send(self, data: Any, flags: int = 0) -> int:
        self._enforce_deadline()
        return self._sock.send(data, flags)

    def sendall(self, data: Any, flags: int = 0) -> None:
        view = memoryview(data)
        total = len(view)
        sent = 0
        while sent < total:
            self._enforce_deadline()
            n = self._sock.send(view[sent:], flags)
            if n <= 0:
                raise OSError("Socket connection broken during sendall.")
            sent += n

    def makefile(self, mode: str = "r", buffering: int | None = None, **kwargs: Any) -> Any:
        self._enforce_deadline()
        if mode == "rb" and not kwargs:
            self._io_refs += 1
            try:
                raw = socket.SocketIO(self, "rb")  # type: ignore[arg-type]
                buf_size = io.DEFAULT_BUFFER_SIZE if buffering is None else buffering
                if buf_size == 0:
                    return raw
                return io.BufferedReader(raw, buf_size)
            except Exception:
                self._decref_socketios()
                raise
        return self._sock.makefile(mode, buffering=buffering, **kwargs)

    def settimeout(self, value: float | None) -> None:
        rem = self._overall_deadline - self._monotonic()
        if rem <= 0.0:
            raise _network_error(
                "request_timeout",
                "Paymos API request exceeded monotonic wall-clock deadline.",
                status=408,
            )
        if value is None or value > rem:
            self._sock.settimeout(rem)
        else:
            self._sock.settimeout(value)

    def _incref(self) -> None:
        self._io_refs += 1

    def _decref_socketios(self) -> None:
        if self._io_refs > 0:
            self._io_refs -= 1
        if self._closed and self._io_refs <= 0:
            self._sock.close()

    def close(self) -> None:
        self._closed = True
        if self._io_refs <= 0:
            self._sock.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


class PinnedHTTPConnection(http.client.HTTPConnection):
    """Hardened stdlib loopback HTTP connection (zero env proxies)."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        overall_deadline: float,
        monotonic: Callable[[], float],
    ) -> None:
        rem = max(0.001, overall_deadline - monotonic())
        super().__init__(host=host, port=port, timeout=rem)
        self._overall_deadline = overall_deadline
        self._monotonic = monotonic

    def connect(self) -> None:
        raw_sock = connect_pinned_socket(
            self.host,
            self.port,
            require_loopback=True,
            overall_deadline=self._overall_deadline,
            monotonic=self._monotonic,
        )
        self.sock = DeadlineSocket(  # type: ignore[assignment]
            raw_sock,
            overall_deadline=self._overall_deadline,
            monotonic=self._monotonic,
        )


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Hardened stdlib DNS-pinned TLS 1.2+ HTTPS connection (zero env proxies)."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        ssl_context: ssl.SSLContext,
        require_loopback: bool,
        overall_deadline: float,
        monotonic: Callable[[], float],
    ) -> None:
        rem = max(0.001, overall_deadline - monotonic())
        super().__init__(host=host, port=port, timeout=rem, context=ssl_context)
        self._ssl_context = ssl_context
        self._require_loopback = require_loopback
        self._overall_deadline = overall_deadline
        self._monotonic = monotonic

    def connect(self) -> None:
        raw_sock = connect_pinned_socket(
            self.host,
            self.port,
            require_loopback=self._require_loopback,
            overall_deadline=self._overall_deadline,
            monotonic=self._monotonic,
        )
        rem = self._overall_deadline - self._monotonic()
        if rem <= 0.0:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise _network_error("request_timeout", "Paymos API TLS handshake timed out.", status=408)
        raw_sock.settimeout(rem)
        try:
            tls_sock = self._ssl_context.wrap_socket(raw_sock, server_hostname=self.host)
        except (ssl.SSLError, socket.timeout, OSError) as exc:
            try:
                raw_sock.close()
            except OSError:
                pass
            if isinstance(exc, socket.timeout):
                raise _network_error("request_timeout", "Paymos API TLS handshake timed out.", status=408) from exc
            raise _network_error("tls_error", "Paymos API TLS handshake verification failed.") from exc
        self.sock = DeadlineSocket(  # type: ignore[assignment]
            tls_sock,
            overall_deadline=self._overall_deadline,
            monotonic=self._monotonic,
        )


def read_bounded_response(
    resp: http.client.HTTPResponse,
    *,
    max_bytes: int,
    overall_deadline: float,
    monotonic: Callable[[], float],
) -> bytes:
    """Read HTTP response stream with strict raw byte cap, bounded decompression, and wall-clock deadline."""
    content_length_raw = resp.getheader("Content-Length")
    if content_length_raw is not None:
        cleaned_cl = content_length_raw.strip()
        if cleaned_cl.isdigit() and int(cleaned_cl) > max_bytes:
            raise _network_error(
                "response_too_large",
                "Paymos API response Content-Length exceeds maximum allowed size.",
                status=502,
            )

    content_encoding = (resp.getheader("Content-Encoding") or "").strip().lower()
    if content_encoding not in ("", "identity", "gzip", "deflate"):
        raise _network_error(
            "unsupported_encoding",
            "Paymos API returned an unsupported Content-Encoding.",
            status=502,
        )

    raw_chunks: list[bytes] = []
    raw_total = 0
    while True:
        if overall_deadline - monotonic() <= 0.0:
            raise _network_error("request_timeout", "Paymos API response read exceeded deadline.", status=408)
        chunk = resp.read(_STREAM_CHUNK_BYTES)
        if not chunk:
            break
        raw_total += len(chunk)
        if raw_total > max_bytes:
            raise _network_error(
                "response_too_large",
                "Paymos API response body exceeds maximum allowed size.",
                status=502,
            )
        raw_chunks.append(chunk)

    raw_data = b"".join(raw_chunks)
    if content_encoding in ("", "identity"):
        return raw_data

    wbits = (16 + zlib.MAX_WBITS) if content_encoding == "gzip" else zlib.MAX_WBITS
    try:
        decomp = zlib.decompressobj(wbits)
        out = decomp.decompress(raw_data, max_bytes + 1)
        if len(out) > max_bytes or decomp.unconsumed_tail:
            raise _network_error(
                "response_too_large",
                "Decompressed Paymos API response exceeds maximum allowed size.",
                status=502,
            )
        tail = decomp.flush(max_bytes - len(out) + 1)
        if len(out) + len(tail) > max_bytes:
            raise _network_error(
                "response_too_large",
                "Decompressed Paymos API response exceeds maximum allowed size.",
                status=502,
            )
        return out + tail
    except zlib.error as exc:
        raise _network_error("corrupt_response", "Failed to decompress Paymos API response.") from exc
