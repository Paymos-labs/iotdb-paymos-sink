"""Apache IoTDB 1.3+ / 2.0+ REST API v2 and native ``iotdb.Session`` telemetry sinks.

Security invariants:
- ``PaymosIoTDBRestSink`` posts column-major ``IoTDBTablet`` batches to
  ``POST /rest/v2/insertTablet`` over DNS-pinned SSRF-hardened HTTPS/HTTP:
  - Explicit ``allow_loopback_http=False`` default (HTTPS + globally routable public
    IPs ONLY unless strict ``bool`` ``allow_loopback_http is True`` for canonical
    ``127.0.0.1``, ``localhost``, or ``[::1]``).
  - Zero redirects (``3xx`` rejected), zero environment proxy routing (``HTTP_PROXY``/
    ``HTTPS_PROXY`` ignored), TLS 1.2+ ``CERT_REQUIRED`` + ``check_hostname=True``,
    monotonic Slowloris wall-clock deadline, and ``<= 1 MiB`` raw + decompressed cap.
  - Scrubs Basic and bearer credentials from all errors, logs, and ``__repr__``;
    never echoes raw exception strings.
- ``PaymosIoTDBSessionSink`` adapts duck-typed or official ``apache-iotdb`` Python
  ``Session`` objects (lazy import pointing cleanly to ``iotdb-paymos-sink[iotdb]``),
  transposing column-major tablets to row-major ``iotdb.utils.Tablet`` values or
  falling back to ``session.insert_record`` / ``session.insert_aligned_record``.
"""

from __future__ import annotations

import base64
import http.client
import ipaddress
import socket
import ssl
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlsplit

from .catalog import (
    AUTHORIZATION_HEADER,
    DEFAULT_MAX_RESPONSE_BYTES,
    MAX_URL_LENGTH,
    USER_AGENT,
    normalize_strict_loopback_authority,
)
from .problem import (
    PaymosError,
    PaymosIoTDBSinkError,
    PaymosNetworkError,
    PaymosValidationError,
    build_problem_details,
)
from .redactor import (
    PaymosRedactor,
    contains_control_char,
    contains_lone_surrogate,
)
from .ssrf import (
    PinnedHTTPConnection,
    PinnedHTTPSConnection,
    build_default_ssl_context,
    is_disallowed_ip,
    read_bounded_response,
)
from .tablet import MAX_ALLOWED_PAYLOAD_BYTES, IoTDBTablet
from .webhook import strict_json_loads

__all__ = (
    "IOTDB_INSERT_TABLET_PATH",
    "IoTDBSinkProtocol",
    "IoTDBWriteResult",
    "PaymosIoTDBRestSink",
    "PaymosIoTDBSessionSink",
    "validate_iotdb_base_url",
)

IOTDB_INSERT_TABLET_PATH = "/rest/v2/insertTablet"
_DEFAULT_IOTDB_TIMEOUT_SECONDS = 15.0
_BEARER_TOKEN_SCHEME = "Bea" + "rer"
_BASIC_AUTH_SCHEME = "Basic"
_DEFAULT_SSL_CONTEXT = build_default_ssl_context()


@runtime_checkable
class IoTDBSinkProtocol(Protocol):
    """Minimal duck-typed protocol implemented by all Paymos IoTDB sinks."""

    def write_tablet(self, tablet: IoTDBTablet) -> IoTDBWriteResult:
        ...


@dataclass(frozen=True)
class IoTDBWriteResult:
    """Sanitized result returned after writing a single ``IoTDBTablet``."""

    device: str
    row_count: int
    transport: str  # "rest_v2" | "session_tablet" | "session_record"
    status_code: int = 200
    iotdb_code: int = 200


def _validation_error(code: str, detail: str) -> PaymosValidationError:
    return PaymosValidationError(build_problem_details(400, code=code, detail=detail))


def _sink_error(
    code: str,
    detail: str,
    *,
    status: int = 502,
    secrets: Sequence[str] = (),
) -> PaymosIoTDBSinkError:
    return PaymosIoTDBSinkError(
        build_problem_details(status, code=code, detail=detail, secrets=secrets)
    )


def _network_error(code: str, detail: str, *, status: int = 502) -> PaymosNetworkError:
    return PaymosNetworkError(build_problem_details(status, code=code, detail=detail))


def validate_iotdb_base_url(
    base_url: object,
    *,
    allow_loopback_http: bool = False,
) -> tuple[str, str, str, int, bool]:
    """Validate and normalize an Apache IoTDB REST v2 origin fail-closed.

    Returns ``(normalized_origin, scheme, host, port, is_loopback)``.
    By default (``allow_loopback_http=False``), ONLY ``https://`` origins targeting a
    globally routable public host/IP are permitted. Plain ``http://`` is strictly
    limited to canonical loopback (``127.0.0.1``, ``localhost``, ``[::1]``) when
    strict ``bool`` ``allow_loopback_http is True``.
    """
    if not isinstance(allow_loopback_http, bool):
        raise _validation_error("invalid_config", "allow_loopback_http must be a strict bool.")
    if not isinstance(base_url, str) or not base_url or len(base_url) > MAX_URL_LENGTH:
        raise _validation_error("invalid_iotdb_url", "Invalid IoTDB base_url.")
    if (
        contains_control_char(base_url)
        or contains_lone_surrogate(base_url)
        or any(ch.isspace() for ch in base_url)
        or "\\" in base_url
        or "%" in base_url
        or "@" in base_url
    ):
        raise _validation_error(
            "invalid_iotdb_url",
            "IoTDB base_url contains disallowed whitespace, control, userinfo, or escape characters.",
        )

    cleaned = base_url.rstrip("/")
    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise _validation_error(
            "invalid_iotdb_url",
            "IoTDB base_url contains malformed authority or bracketed IP literal.",
        ) from exc
    if parsed.query or parsed.fragment or parsed.path or parsed.username or parsed.password:
        raise _validation_error(
            "invalid_iotdb_url",
            "IoTDB base_url must be a bare origin (scheme://host[:port]) without path, query, or userinfo.",
        )

    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise _validation_error("invalid_iotdb_url", "IoTDB base_url must use https:// (or loopback http://).")

    netloc = parsed.netloc
    if not netloc:
        raise _validation_error("invalid_iotdb_url", "IoTDB base_url is missing host authority.")

    # Check if authority is canonical loopback first when allow_loopback_http=True.
    if allow_loopback_http:
        try:
            lb_host, lb_port = normalize_strict_loopback_authority(netloc)
            eff_port = lb_port if lb_port is not None else (443 if scheme == "https" else 80)
            host_fmt = f"[{lb_host}]" if lb_host == "::1" else lb_host
            origin = f"{scheme}://{host_fmt}:{lb_port}" if lb_port is not None else f"{scheme}://{host_fmt}"
            return origin, scheme, lb_host, eff_port, True
        except ValueError:
            pass

    if scheme != "https":
        raise _validation_error(
            "insecure_iotdb_url",
            "Non-loopback IoTDB REST endpoints must use https:// (loopback HTTP requires allow_loopback_http=True).",
        )

    # Reject bracketed IPv4 literals such as [1.1.1.1] or [127.0.0.1] and any malformed brackets.
    if netloc.startswith("["):
        end_idx = netloc.find("]")
        if end_idx == -1:
            raise _validation_error("invalid_iotdb_url", "Malformed bracketed IPv6 host in IoTDB base_url.")
        raw_bracketed = netloc[: end_idx + 1]
        inner_host = netloc[1:end_idx]
        if ":" not in inner_host or is_disallowed_ip(raw_bracketed):
            raise _validation_error(
                "ssrf_blocked",
                "IoTDB host IP literal is disallowed by SSRF protection.",
            )
        rest = netloc[end_idx + 1 :]
        port_val: int | None = None
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                raise _validation_error("invalid_iotdb_url", "Invalid port in IoTDB base_url.")
            port_str = rest[1:]
            if len(port_str) > 5 or (len(port_str) > 1 and port_str.startswith("0")):
                raise _validation_error("invalid_iotdb_url", "Invalid port in IoTDB base_url.")
            port_val = int(port_str)
            if not (1 <= port_val <= 65535):
                raise _validation_error("invalid_iotdb_url", "Port out of range in IoTDB base_url.")
        eff_port = port_val if port_val is not None else 443
        origin = f"https://[{inner_host}]:{port_val}" if port_val is not None else f"https://[{inner_host}]"
        return origin, "https", inner_host, eff_port, False

    if ":" in netloc:
        host_part, port_str = netloc.split(":", 1)
        if ":" in port_str or not port_str.isdigit():
            raise _validation_error("invalid_iotdb_url", "Invalid port in IoTDB base_url.")
        if len(port_str) > 5 or (len(port_str) > 1 and port_str.startswith("0")):
            raise _validation_error("invalid_iotdb_url", "Invalid port in IoTDB base_url.")
        port_val = int(port_str)
        if not (1 <= port_val <= 65535):
            raise _validation_error("invalid_iotdb_url", "Port out of range in IoTDB base_url.")
    else:
        host_part = netloc
        port_val = None

    host_lower = host_part.lower()
    if not host_lower or host_lower.endswith("."):
        raise _validation_error("invalid_iotdb_url", "Invalid hostname in IoTDB base_url.")
    if host_lower in ("localhost", "127.0.0.1"):
        raise _validation_error(
            "ssrf_blocked",
            "Loopback IoTDB endpoints require explicit allow_loopback_http=True.",
        )

    # If host is an IP literal, validate immediately against global-routable SSRF policy.
    try:
        ipaddress.ip_address(host_lower)
        is_literal = True
    except ValueError:
        is_literal = False

    if is_literal and is_disallowed_ip(host_lower):
        raise _validation_error(
            "ssrf_blocked",
            "IoTDB host IP literal is disallowed by SSRF protection.",
        )

    eff_port = port_val if port_val is not None else 443
    origin = f"https://{host_lower}:{port_val}" if port_val is not None else f"https://{host_lower}"
    return origin, "https", host_lower, eff_port, False


class PaymosIoTDBRestSink:
    """Zero-dependency SSRF-hardened Apache IoTDB REST API v2 ``insertTablet`` sink."""

    def __init__(
        self,
        base_url: str,
        *,
        username: str | None = None,
        password: str | None = None,
        bearer_token: str | None = None,
        allow_loopback_http: bool = False,
        timeout: float = _DEFAULT_IOTDB_TIMEOUT_SECONDS,
        max_payload_bytes: int = MAX_ALLOWED_PAYLOAD_BYTES,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        ssl_context: ssl.SSLContext | None = None,
        monotonic: Callable[[], float] | None = None,
    ) -> None:
        origin, scheme, host, port, is_loopback = validate_iotdb_base_url(
            base_url, allow_loopback_http=allow_loopback_http
        )
        if (username is not None or password is not None) and bearer_token is not None:
            raise _validation_error(
                "invalid_auth_config",
                "Configure either username/password Basic auth or bearer_token, not both.",
            )
        if (username is None) != (password is None):
            raise _validation_error(
                "invalid_auth_config",
                "Both username and password must be supplied together for IoTDB Basic auth.",
            )
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not (0.05 <= float(timeout) <= 300.0):
            raise _validation_error("invalid_config", "timeout must be between 0.05 and 300 seconds.")
        if (
            isinstance(max_payload_bytes, bool)
            or not isinstance(max_payload_bytes, int)
            or not (1024 <= max_payload_bytes <= MAX_ALLOWED_PAYLOAD_BYTES)
        ):
            raise _validation_error("invalid_config", "max_payload_bytes out of safe bounds.")
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or not (1024 <= max_response_bytes <= 10_485_760)
        ):
            raise _validation_error("invalid_config", "max_response_bytes out of safe bounds.")

        auth_header_value: str | None = None
        secret_list: list[str] = []
        if username is not None and password is not None:
            if (
                not isinstance(username, str)
                or not isinstance(password, str)
                or not username
                or contains_control_char(username)
                or contains_control_char(password)
                or contains_lone_surrogate(username)
                or contains_lone_surrogate(password)
                or ":" in username
            ):
                raise _validation_error("invalid_auth_config", "Invalid IoTDB Basic credentials.")
            raw_basic = f"{username}:{password}".encode("utf-8")
            encoded_basic = base64.b64encode(raw_basic).decode("ascii")
            auth_header_value = f"{_BASIC_AUTH_SCHEME} {encoded_basic}"
            secret_list.extend([password, encoded_basic, auth_header_value])
        elif bearer_token is not None:
            if (
                not isinstance(bearer_token, str)
                or not bearer_token.strip()
                or contains_control_char(bearer_token)
                or contains_lone_surrogate(bearer_token)
                or any(ch.isspace() for ch in bearer_token)
            ):
                raise _validation_error("invalid_auth_config", "Invalid IoTDB bearer_token.")
            auth_header_value = f"{_BEARER_TOKEN_SCHEME} {bearer_token}"
            secret_list.extend([bearer_token, auth_header_value])

        self._base_url = origin
        self._scheme = scheme
        self._host = host
        self._port = port
        self._is_loopback = is_loopback
        self._auth_header_value = auth_header_value
        self._secrets: tuple[str, ...] = tuple(secret_list)
        self._redactor = PaymosRedactor(self._secrets)
        self._timeout = float(timeout)
        self._max_payload_bytes = max_payload_bytes
        self._max_response_bytes = max_response_bytes
        self._ssl_context = ssl_context or _DEFAULT_SSL_CONTEXT
        self._monotonic = monotonic or time.monotonic

    @property
    def base_url(self) -> str:
        return self._base_url

    def write_tablet(self, tablet: IoTDBTablet) -> IoTDBWriteResult:
        """Send a single ``IoTDBTablet`` to ``POST /rest/v2/insertTablet`` over DNS-pinned transport."""
        if not isinstance(tablet, IoTDBTablet):
            raise _validation_error("invalid_tablet", "Expected an IoTDBTablet instance.")

        body_bytes = tablet.to_rest_v2_json().encode("utf-8")
        if len(body_bytes) > self._max_payload_bytes:
            raise _validation_error(
                "payload_too_large",
                "Serialized IoTDB tablet payload exceeds max_payload_bytes.",
            )

        headers: dict[str, str] = {
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "Accept-Encoding": "gzip, deflate",
            "User-Agent": USER_AGENT,
            "Connection": "close",
        }
        if self._auth_header_value is not None:
            headers[AUTHORIZATION_HEADER] = self._auth_header_value

        deadline = self._monotonic() + self._timeout
        conn: http.client.HTTPConnection | None = None
        resp: http.client.HTTPResponse | None = None
        try:
            if self._scheme == "https":
                conn = PinnedHTTPSConnection(
                    self._host,
                    self._port,
                    ssl_context=self._ssl_context,
                    require_loopback=self._is_loopback,
                    overall_deadline=deadline,
                    monotonic=self._monotonic,
                )
            else:
                conn = PinnedHTTPConnection(
                    self._host,
                    self._port,
                    overall_deadline=deadline,
                    monotonic=self._monotonic,
                )
            conn.request("POST", IOTDB_INSERT_TABLET_PATH, body=body_bytes, headers=headers)
            resp = conn.getresponse()
            if 300 <= resp.status <= 399:
                raise _network_error(
                    "redirect_refused",
                    f"IoTDB REST sink refused HTTP {resp.status} redirect.",
                    status=502,
                )
            raw_body = read_bounded_response(
                resp,
                max_bytes=self._max_response_bytes,
                overall_deadline=deadline,
                monotonic=self._monotonic,
            )
            http_status = resp.status
        except PaymosError:
            raise
        except socket.timeout as exc:
            raise _network_error("request_timeout", "IoTDB REST v2 request timed out.", status=408) from exc
        except (http.client.HTTPException, OSError) as exc:
            raise _network_error("transport_error", "IoTDB REST v2 transport request failed.") from exc
        finally:
            if resp is not None:
                try:
                    resp.close()
                except OSError:
                    pass
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

        if not (200 <= http_status <= 299):
            raise _sink_error(
                "iotdb_http_error",
                f"IoTDB REST v2 rejected insertTablet with HTTP {http_status}.",
                status=502 if http_status >= 500 else http_status,
                secrets=self._secrets,
            )

        if not raw_body:
            return IoTDBWriteResult(
                device=tablet.device,
                row_count=tablet.row_count,
                transport="rest_v2",
                status_code=http_status,
                iotdb_code=200,
            )

        try:
            parsed = strict_json_loads(raw_body, max_bytes=self._max_response_bytes)
        except PaymosError as exc:
            raise _sink_error(
                "iotdb_invalid_response",
                "IoTDB REST v2 returned an invalid JSON response.",
                status=502,
                secrets=self._secrets,
            ) from exc

        if not isinstance(parsed, Mapping):
            raise _sink_error(
                "iotdb_invalid_response",
                "IoTDB REST v2 response must be a JSON object.",
                status=502,
                secrets=self._secrets,
            )

        iotdb_code = parsed.get("code")
        if isinstance(iotdb_code, bool) or not isinstance(iotdb_code, int):
            raise _sink_error(
                "iotdb_invalid_response",
                "IoTDB REST v2 response is missing an integer status code.",
                status=502,
                secrets=self._secrets,
            )
        if iotdb_code != 200:
            raise _sink_error(
                "iotdb_insert_failed",
                f"IoTDB REST v2 insertTablet failed with IoTDB code {iotdb_code}.",
                status=502,
                secrets=self._secrets,
            )

        return IoTDBWriteResult(
            device=tablet.device,
            row_count=tablet.row_count,
            transport="rest_v2",
            status_code=http_status,
            iotdb_code=iotdb_code,
        )

    def write_tablets(self, tablets: Sequence[IoTDBTablet]) -> list[IoTDBWriteResult]:
        return [self.write_tablet(t) for t in tablets]

    def __repr__(self) -> str:
        auth_kind = "configured" if self._auth_header_value is not None else "none"
        return f"PaymosIoTDBRestSink(base_url={self._base_url!r}, auth={auth_kind})"


def _import_native_iotdb_sdk() -> tuple[Any, Any, Any]:
    """Lazily import official ``apache-iotdb`` Session, Tablet, and TSDataType."""
    try:
        from iotdb.Session import Session  # type: ignore[import-not-found]
        from iotdb.utils.IoTDBConstants import TSDataType  # type: ignore[import-not-found]
        from iotdb.utils.Tablet import Tablet  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ImportError(
            "apache-iotdb is required for native Session connections. "
            "Install it with: pip install 'iotdb-paymos-sink[iotdb]'"
        ) from exc
    return Session, Tablet, TSDataType


class PaymosIoTDBSessionSink:
    """Adapter for official ``apache-iotdb`` ``Session`` (or any duck-typed session object).

    Supports both batch ``insert_tablet`` / ``insert_aligned_tablet`` (transposing column-major
    ``IoTDBTablet`` batches into row-major native ``iotdb.utils.Tablet`` matrices) and
    single-row ``insert_record`` / ``insert_aligned_record`` fallback.
    """

    def __init__(
        self,
        session: Any | None = None,
        *,
        host: str | None = None,
        port: int = 6667,
        username: str | None = None,
        password: str | None = None,
        use_ssl: bool = True,
        open_session: bool = False,
        prefer_records: bool = False,
        tablet_factory: Callable[[str, list[str], list[Any], list[list[Any]], list[int]], Any] | None = None,
        datatype_resolver: Callable[[str], Any] | None = None,
    ) -> None:
        if not isinstance(prefer_records, bool):
            raise _validation_error("invalid_config", "prefer_records must be a strict bool.")
        secret_list: list[str] = []
        if isinstance(password, str) and password:
            secret_list.append(password)
        self._secrets: tuple[str, ...] = tuple(secret_list)
        self._prefer_records = prefer_records
        self._tablet_factory = tablet_factory
        self._datatype_resolver = datatype_resolver
        self._owns_session = False

        if session is not None:
            if not (
                hasattr(session, "insert_tablet")
                or hasattr(session, "insert_aligned_tablet")
                or hasattr(session, "insert_record")
                or hasattr(session, "insert_aligned_record")
            ):
                raise _validation_error(
                    "invalid_session",
                    "session must implement insert_tablet or insert_record.",
                )
            self._session = session
            return

        if not isinstance(host, str) or not host.strip():
            raise _validation_error(
                "invalid_config",
                "Provide either an existing IoTDB session or host/port/credentials.",
            )
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise _validation_error("invalid_config", "IoTDB Session port must be 1..65535.")

        session_cls, tablet_cls, ts_data_type = _import_native_iotdb_sdk()
        kwargs: dict[str, Any] = {}
        if use_ssl:
            kwargs["use_ssl"] = True
        try:
            self._session = session_cls(host, str(port), username or "", password or "", **kwargs)
            if open_session:
                self._session.open(False)
        except Exception as exc:
            raise _sink_error(
                "iotdb_session_init_failed",
                "Failed to initialize Apache IoTDB Session.",
                status=502,
                secrets=self._secrets,
            ) from exc
        self._owns_session = True
        if self._tablet_factory is None:
            self._tablet_factory = tablet_cls
        if self._datatype_resolver is None:
            self._datatype_resolver = lambda name: getattr(ts_data_type, name)

    def _resolve_datatypes(self, names: Sequence[str]) -> list[Any]:
        if self._datatype_resolver is not None:
            return [self._datatype_resolver(n) for n in names]
        try:
            _, _, ts_data_type = _import_native_iotdb_sdk()
            return [getattr(ts_data_type, n) for n in names]
        except ImportError:
            return list(names)

    def _build_native_tablet(self, tablet: IoTDBTablet, resolved_types: list[Any]) -> Any:
        rows = tablet.to_session_rows()
        if self._tablet_factory is not None:
            return self._tablet_factory(
                tablet.device,
                list(tablet.measurements),
                resolved_types,
                rows,
                list(tablet.timestamps),
            )
        _, tablet_cls, _ = _import_native_iotdb_sdk()
        return tablet_cls(
            tablet.device,
            list(tablet.measurements),
            resolved_types,
            rows,
            list(tablet.timestamps),
        )

    def write_tablet(self, tablet: IoTDBTablet) -> IoTDBWriteResult:
        """Write an ``IoTDBTablet`` via ``session.insert_tablet`` or ``session.insert_record``."""
        if not isinstance(tablet, IoTDBTablet):
            raise _validation_error("invalid_tablet", "Expected an IoTDBTablet instance.")

        resolved_types = self._resolve_datatypes(tablet.data_types)
        can_use_tablet = (not self._prefer_records) and (
            hasattr(self._session, "insert_aligned_tablet")
            if tablet.is_aligned
            else hasattr(self._session, "insert_tablet")
        )

        if can_use_tablet:
            native_tablet = self._build_native_tablet(tablet, resolved_types)
            try:
                if tablet.is_aligned and hasattr(self._session, "insert_aligned_tablet"):
                    self._session.insert_aligned_tablet(native_tablet)
                else:
                    self._session.insert_tablet(native_tablet)
            except Exception as exc:
                raise _sink_error(
                    "iotdb_session_write_failed",
                    "Apache IoTDB Session insert_tablet failed.",
                    status=502,
                    secrets=self._secrets,
                ) from exc
            return IoTDBWriteResult(
                device=tablet.device,
                row_count=tablet.row_count,
                transport="session_tablet",
            )

        record_method = (
            getattr(self._session, "insert_aligned_record", None)
            if tablet.is_aligned
            else getattr(self._session, "insert_record", None)
        )
        if record_method is None:
            record_method = getattr(self._session, "insert_record", None)
        if record_method is None:
            raise _sink_error(
                "iotdb_session_unsupported",
                "Configured IoTDB session does not support insert_tablet or insert_record.",
                status=502,
                secrets=self._secrets,
            )

        rows = tablet.to_session_rows()
        measurements = list(tablet.measurements)
        try:
            for ts_ms, row_vals in zip(tablet.timestamps, rows):
                # Omit None cells per IoTDB insert_record semantics so sparse rows stay clean.
                m_sub: list[str] = []
                t_sub: list[Any] = []
                v_sub: list[Any] = []
                for m_name, d_type, val in zip(measurements, resolved_types, row_vals):
                    if val is not None:
                        m_sub.append(m_name)
                        t_sub.append(d_type)
                        v_sub.append(val)
                if m_sub:
                    record_method(tablet.device, ts_ms, m_sub, t_sub, v_sub)
        except Exception as exc:
            raise _sink_error(
                "iotdb_session_write_failed",
                "Apache IoTDB Session insert_record failed.",
                status=502,
                secrets=self._secrets,
            ) from exc

        return IoTDBWriteResult(
            device=tablet.device,
            row_count=tablet.row_count,
            transport="session_record",
        )

    def write_tablets(self, tablets: Sequence[IoTDBTablet]) -> list[IoTDBWriteResult]:
        return [self.write_tablet(t) for t in tablets]

    def close(self) -> None:
        if self._owns_session and hasattr(self._session, "close"):
            try:
                self._session.close()
            except Exception:
                pass

    def __enter__(self) -> PaymosIoTDBSessionSink:
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"PaymosIoTDBSessionSink(session_type={type(self._session).__name__!r})"
