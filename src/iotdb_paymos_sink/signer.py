"""Canonical Paymos Merchant API v1 HMAC-SHA256 request signer & route-role guard.

Exact 5-line signing string specification:
    ``{TIMESTAMP}\\n{UPPERCASE_HTTP_METHOD}\\n{PATH}\\n{CANONICAL_QUERY_WITH_OPTIONAL_QMARK}\\n{BODY_SHA256_OR_EMPTY}``

Body hash rule:
- Lowercase hex SHA-256 of the exact request body bytes when non-empty.
- EMPTY STRING ``""`` when the request has no body (NEVER ``sha256("") = e3b0c442...``).

Query rule:
- RFC 3986 encode BEFORE lexicographical sorting (including repeated values).
- Prefixed with ``?`` in the signing string whenever non-empty; ``""`` when empty.
- Allows clean ``wgt_*`` / ``WGT_*`` identifiers on ``external_order_id`` and
  ``external_id`` query filters while rejecting any embedded secrets (including
  ``Bearer`` / ``Basic`` / ``sk_*`` / ``pk_*`` / ``rk_*`` / ``whsec_*`` in ``cursor``
  or any other query parameter whenever ``redact_secrets(v) != v``).

Wire headers:
- ``Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}``
- ``X-Request-Timestamp: {unix_timestamp_seconds}``
- ``GET /v1/time`` is unsigned.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import parse_qsl

from .catalog import (
    AUTHORIZATION_HEADER,
    AUTHORIZATION_SCHEME_PREFIX,
    MAX_UNIX_TIMESTAMP,
    REQUEST_TIMESTAMP_HEADER,
    rfc3986_encode,
    validate_api_path,
)
from .redactor import (
    KeyEnvironment,
    KeyMetadata,
    KeyRole,
    contains_anchored_secret_prefix,
    contains_control_char,
    contains_lone_surrogate,
    contains_non_widget_secret_prefix,
    decode_escaped_variants,
    is_clean_allowing_widget_token,
    redact_secrets,
    validate_credential_pair,
)

__all__ = (
    "EMPTY_BODY_SHA256_HEX",
    "WIDGET_ALLOWED_QUERY_KEYS",
    "SignedRequestHeaders",
    "build_signing_string",
    "canonicalize_query",
    "compute_body_sha256_hex",
    "parse_retry_after_seconds",
    "required_role_for_route",
    "sign_request",
    "utf16_len",
    "validate_route_credentials",
)

EMPTY_BODY_SHA256_HEX = hashlib.sha256(b"").hexdigest()
WIDGET_ALLOWED_QUERY_KEYS: frozenset[str] = frozenset({"external_order_id", "external_id"})

_ALLOWED_HTTP_METHODS: frozenset[str] = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})


@dataclass(frozen=True)
class SignedRequestHeaders:
    """Canonical signed headers for a single Paymos Merchant API request."""

    authorization: str
    request_timestamp: str
    canonical_query: str
    body_sha256: str

    def as_header_dict(self) -> dict[str, str]:
        return {
            AUTHORIZATION_HEADER: self.authorization,
            REQUEST_TIMESTAMP_HEADER: self.request_timestamp,
        }


def utf16_len(value: str) -> int:
    """Return the exact UTF-16 code unit count (matching .NET ``string.Length``)."""
    if not isinstance(value, str):
        raise TypeError("value must be str.")
    if contains_lone_surrogate(value):
        raise ValueError("value must not contain lone UTF-16 surrogates.")
    return len(value.encode("utf-16-le")) // 2


def parse_retry_after_seconds(value: object, *, now: float | None = None) -> int | None:
    """Parse an HTTP ``Retry-After`` delta-seconds or HTTP-date header into bounded ``0..86400`` seconds."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 64 or contains_control_char(cleaned):
        return None
    if cleaned.isdigit():
        seconds = int(cleaned)
        return min(max(seconds, 0), 86_400)
    try:
        dt = parsedate_to_datetime(cleaned)
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    now_ts = time.time() if now is None else now
    delta = int(dt.timestamp() - now_ts)
    if delta < 0:
        return 0
    return min(delta, 86_400)


def compute_body_sha256_hex(body: bytes | bytearray | memoryview | str | None) -> str:
    """Return lowercase hex SHA-256 of raw request body bytes, or ``""`` when body is empty."""
    if body is None or body == b"" or body == "":
        return ""
    if isinstance(body, str):
        if contains_lone_surrogate(body):
            raise ValueError("Request body string must not contain lone UTF-16 surrogates.")
        raw = body.encode("utf-8", errors="strict")
    elif isinstance(body, (bytes, bytearray, memoryview)):
        raw = bytes(body)
    else:
        raise TypeError("body must be bytes, str, or None.")
    if not raw:
        return ""
    return hashlib.sha256(raw).hexdigest()


def _validate_query_key(key: str) -> str:
    if not isinstance(key, str) or not key:
        raise ValueError("Query parameter name must be a non-empty string.")
    if contains_control_char(key) or contains_lone_surrogate(key):
        raise ValueError("Query parameter name contains disallowed control characters.")
    if redact_secrets(key) != key or contains_anchored_secret_prefix(key):
        raise ValueError("Query parameter name must not contain credentials or secrets.")
    for variant in decode_escaped_variants(key):
        if contains_control_char(variant) or contains_lone_surrogate(variant):
            raise ValueError("Query parameter name contains encoded control characters.")
        if contains_anchored_secret_prefix(variant):
            raise ValueError("Query parameter name must not contain encoded credentials.")
    return key


def _validate_query_string_value(key: str, value: str) -> str:
    if contains_control_char(value) or contains_lone_surrogate(value):
        raise ValueError("Query parameter value contains disallowed control characters.")
    allow_widget = key in WIDGET_ALLOWED_QUERY_KEYS
    if allow_widget:
        if not is_clean_allowing_widget_token(value):
            raise ValueError(f"Query parameter '{key}' must not contain credentials or secrets.")
        for variant in decode_escaped_variants(value):
            if contains_control_char(variant) or contains_lone_surrogate(variant):
                raise ValueError(f"Query parameter '{key}' contains encoded control characters.")
            if contains_non_widget_secret_prefix(variant) or not is_clean_allowing_widget_token(variant):
                raise ValueError(f"Query parameter '{key}' must not contain encoded credentials.")
    else:
        if redact_secrets(value) != value or contains_anchored_secret_prefix(value):
            raise ValueError(f"Query parameter '{key}' must not contain credentials or secrets.")
        for variant in decode_escaped_variants(value):
            if contains_control_char(variant) or contains_lone_surrogate(variant):
                raise ValueError(f"Query parameter '{key}' contains encoded control characters.")
            if contains_anchored_secret_prefix(variant) or redact_secrets(variant) != variant:
                raise ValueError(f"Query parameter '{key}' must not contain encoded credentials.")
    return value


def _stringify_query_value(key: str, value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return _validate_query_string_value(key, value)
    raise TypeError("Query parameter values must be str, int, or bool (never float).")


def canonicalize_query(
    params: Mapping[str, object] | Sequence[tuple[str, object]] | None,
) -> str:
    """Canonicalize query parameters by RFC 3986 encoding BEFORE lexicographical sorting.

    Supports both mappings (including repeated-key list/tuple values) and pair sequences.
    Skips ``None`` values.
    Allows clean ``wgt_*``/``WGT_*`` tokens on ``external_order_id`` and ``external_id``
    while rejecting any embedded secret (e.g. ``Bearer ...`` in ``cursor``).
    """
    if params is None:
        return ""
    raw_pairs: list[tuple[str, str]] = []
    if isinstance(params, Mapping):
        for k, v in params.items():
            clean_k = _validate_query_key(k)
            if v is None:
                continue
            if isinstance(v, (list, tuple)):
                for item in v:
                    if item is None:
                        continue
                    raw_pairs.append((clean_k, _stringify_query_value(clean_k, item)))
            else:
                raw_pairs.append((clean_k, _stringify_query_value(clean_k, v)))
    elif isinstance(params, Sequence) and not isinstance(params, (str, bytes, bytearray)):
        for entry in params:
            if not isinstance(entry, tuple) or len(entry) != 2:
                raise ValueError("Query sequence entries must be (key, value) 2-tuples.")
            k, v = entry
            clean_k = _validate_query_key(k)
            if v is None:
                continue
            raw_pairs.append((clean_k, _stringify_query_value(clean_k, v)))
    else:
        raise TypeError("params must be a mapping, sequence of (key, value) pairs, or None.")

    if not raw_pairs:
        return ""
    encoded_pairs = [(rfc3986_encode(k), rfc3986_encode(v)) for k, v in raw_pairs]
    encoded_pairs.sort(key=lambda pair: (pair[0], pair[1]))
    return "&".join(f"{ek}={ev}" for ek, ev in encoded_pairs)


def _validate_preencoded_query_string(raw_query: str) -> str:
    if contains_control_char(raw_query) or contains_lone_surrogate(raw_query):
        raise ValueError("Canonical query string contains disallowed characters.")
    stripped = raw_query[1:] if raw_query.startswith("?") else raw_query
    if not stripped:
        return ""
    for k, v in parse_qsl(stripped, keep_blank_values=True, strict_parsing=False):
        _validate_query_key(k)
        if v:
            _validate_query_string_value(k, v)
    return stripped


def _reject_active_secret_in_component(component: str, api_secret: str, label: str) -> None:
    if not component or not api_secret:
        return
    enc_upper = rfc3986_encode(api_secret)
    enc_lower = enc_upper.lower()
    if api_secret in component or enc_upper in component or enc_lower in component:
        raise ValueError(f"{label} must not contain the API signing secret.")
    for variant in decode_escaped_variants(component):
        if api_secret in variant or enc_upper in variant or enc_lower in variant:
            raise ValueError(f"{label} must not contain an encoded API signing secret.")


def required_role_for_route(method: str, path: str) -> tuple[KeyRole | None, bool]:
    """Return ``(required_key_role, sandbox_only)`` for a Merchant API ``(method, path)``.

    Returns ``(None, False)`` for unsigned ``GET /v1/time``. Raises ``ValueError`` for
    unrecognized routes so credentials are never accidentally signed for wrong endpoints.
    """
    if not isinstance(method, str) or not method:
        raise ValueError("HTTP method is required.")
    upper_method = method.upper()
    if upper_method not in _ALLOWED_HTTP_METHODS:
        raise ValueError(f"Unsupported HTTP method: {upper_method!r}.")
    clean_path = validate_api_path(path)
    segments = clean_path.split("/")[1:]  # starts with "v1"
    if len(segments) < 2 or segments[0] != "v1":
        raise ValueError("API path must start with /v1/.")

    resource = segments[1]
    if resource == "time":
        if upper_method == "GET" and len(segments) == 2:
            return None, False
        raise ValueError("Only GET /v1/time is supported on the time endpoint.")

    if resource == "balances":
        if upper_method == "GET" and len(segments) == 2:
            return KeyRole.PAYOUT, False
        raise ValueError("Only GET /v1/balances is supported on the balances endpoint.")

    if resource == "withdrawals":
        return KeyRole.PAYOUT, False

    if resource in ("invoices", "payment-channels", "payment-channel-deposits", "refunds"):
        return KeyRole.PAYMENT, False

    if resource == "sandbox":
        if len(segments) < 3:
            raise ValueError("Incomplete sandbox path.")
        sub = segments[2]
        if sub == "withdrawals":
            return KeyRole.PAYOUT, True
        if sub in ("invoices", "payment-channels", "refunds"):
            return KeyRole.PAYMENT, True
        raise ValueError("Unsupported Paymos sandbox route.")

    raise ValueError(f"Unsupported Paymos Merchant API v1 route: {clean_path}.")


def validate_route_credentials(
    api_key: str,
    api_secret: str,
    method: str,
    path: str,
) -> KeyMetadata:
    """Validate that ``(api_key, api_secret)`` has the exact role and environment for ``(method, path)``."""
    meta = validate_credential_pair(api_key, api_secret)
    required_role, sandbox_only = required_role_for_route(method, path)
    if required_role is None:
        raise ValueError("GET /v1/time is unsigned and must not carry API credentials.")
    if meta.role != required_role:
        expected_prefix = "rk_*" if required_role == KeyRole.PAYOUT else "pk_*"
        raise ValueError(
            f"Route {method.upper()} {path} requires a {required_role.value} key ({expected_prefix})."
        )
    if sandbox_only and meta.environment != KeyEnvironment.SANDBOX:
        raise ValueError(
            f"Sandbox route {method.upper()} {path} requires a sandbox (*_test_*) credential pair."
        )
    return meta


def build_signing_string(
    method: str,
    path: str,
    *,
    query: Mapping[str, object] | Sequence[tuple[str, object]] | str | None = None,
    timestamp: int | str,
    body: bytes | bytearray | memoryview | str | None = b"",
) -> tuple[str, str, str]:
    """Construct the exact 5-line Paymos signing string.

    Returns ``(signing_string, canonical_query, body_sha256_hex)``.
    """
    if not isinstance(method, str) or not method:
        raise ValueError("HTTP method is required.")
    upper_method = method.upper()
    if upper_method not in _ALLOWED_HTTP_METHODS:
        raise ValueError(f"Unsupported HTTP method: {upper_method!r}.")
    clean_path = validate_api_path(path)
    ts_str = _validate_timestamp_str(timestamp)
    if isinstance(query, str):
        canon_query = _validate_preencoded_query_string(query)
    else:
        canon_query = canonicalize_query(query)
    signed_query = f"?{canon_query}" if canon_query else ""
    body_hash = compute_body_sha256_hex(body)
    signing_str = f"{ts_str}\n{upper_method}\n{clean_path}\n{signed_query}\n{body_hash}"
    return signing_str, canon_query, body_hash


def _validate_timestamp_str(timestamp: int | str) -> str:
    if isinstance(timestamp, bool):
        raise ValueError("Timestamp must be an integer Unix epoch seconds value.")
    if isinstance(timestamp, int):
        ts_int = timestamp
    elif isinstance(timestamp, str):
        if not timestamp.isdigit() or (len(timestamp) > 1 and timestamp.startswith("0")):
            raise ValueError("Timestamp string must be canonical base-10 Unix epoch seconds.")
        ts_int = int(timestamp)
    else:
        raise ValueError("Timestamp must be an integer Unix epoch seconds value.")
    if ts_int < 0 or ts_int > MAX_UNIX_TIMESTAMP:
        raise ValueError("Timestamp out of valid Unix epoch range.")
    return str(ts_int)


def sign_request(
    api_key: str,
    api_secret: str,
    method: str,
    path: str,
    *,
    query: Mapping[str, object] | Sequence[tuple[str, object]] | str | None = None,
    body: bytes | bytearray | memoryview | str | None = b"",
    timestamp: int | str | None = None,
    enforce_route_role: bool = True,
) -> SignedRequestHeaders:
    """Sign a Paymos Merchant API v1 request with HMAC-SHA256."""
    if enforce_route_role:
        validate_route_credentials(api_key, api_secret, method, path)
    else:
        validate_credential_pair(api_key, api_secret)

    ts_val: int | str = int(datetime.now(timezone.utc).timestamp()) if timestamp is None else timestamp
    ts_str = _validate_timestamp_str(ts_val)
    signing_str, canon_query, body_hash = build_signing_string(
        method,
        path,
        query=query,
        timestamp=ts_str,
        body=body,
    )
    _reject_active_secret_in_component(path, api_secret, "Request path")
    _reject_active_secret_in_component(canon_query, api_secret, "Request query")

    mac = hmac.new(
        api_secret.encode("utf-8"),
        signing_str.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    sig_b64 = base64.b64encode(mac).decode("ascii")
    return SignedRequestHeaders(
        authorization=f"{AUTHORIZATION_SCHEME_PREFIX}{api_key}:{sig_b64}",
        request_timestamp=ts_str,
        canonical_query=canon_query,
        body_sha256=body_hash,
    )
