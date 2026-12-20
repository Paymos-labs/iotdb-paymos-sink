"""Constant-time dual-secret HMAC-SHA256 Paymos webhook verifier, strict pre-body HTTP preflight,
thread-safe binary min-heap ``InMemoryWebhookReplayStore``, RFC 8259 JSON parser,
18-event wire schema validator, and reconciler-integrated dispatcher.

Security invariants:
- Exact pre-body preflight order BEFORE reading any body stream:
  1. ``405`` Method Not Allowed (non-``POST``, ``_method`` query override, method-override headers)
     with ``Allow: POST`` and ``Connection: close``
  2. ``413`` Payload Too Large (declared ``Content-Length > max_body_bytes``) with ``Connection: close``
  3. ``415`` Unsupported Media Type (non-``identity`` ``Content-Encoding`` or non-UTF-8-JSON ``Content-Type``)
     with ``Connection: close``
  4. ``400`` Bad Request (URL path/query malformed ``%ZZ`` or ``%00..%1F``/``%7F``, header syntax,
     ``CL+TE`` conflict, invalid ``TE``, duplicate/malformed ``CL``, forbidden signature aliases,
     duplicate ``X-Webhook-Signature``) with ``Connection: close``
- Constant-time branchless dual-secret HMAC-SHA256 verification returning uniform ``403 Forbidden``
  CHECKED STRICTLY BEFORE consulting the replay store.
- Thread-safe binary min-heap ``InMemoryWebhookReplayStore`` with ``now_seconds`` support,
  128-bit lease ownership tokens, non-evictable active in-flight leases, and ``503`` saturation guard.
- Strict 1-to-1 ``event_type <-> data.status`` and ``is_final`` across all 18 canonical Paymos events:
  - ``withdrawal.processing`` permits ONLY ``pending_review`` | ``signed`` | ``cancelling`` (NEVER ``"processing"``)
  - ``withdrawal.completion_rewound`` permits ONLY ``signed``
  - ``invoice.paid_late`` enforces ``is_final is True``, ``expired``/``underpaid``, and
    ``(paid_late_at or occurred_at) >= expires_at``
- Optional ``get_invoice_state`` / ``save_invoice_state`` reconciler wiring suppresses fulfillment hooks
  whenever ``not reconcile_result.applied``; throwing hooks release the in-flight lease and return
  scrubbed RFC 9457 ``503 Service Unavailable`` with ``Retry-After: 5``.
"""

from __future__ import annotations

import hashlib
import heapq
import hmac
import json
import logging
import math
import re
import secrets
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from .catalog import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    INVOICE_WEBHOOK_EVENTS,
    LATE_PAYMENT_ALLOWED_STATUSES,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    PAYMENT_CHANNEL_WEBHOOK_EVENTS,
    PROBLEM_CONTENT_TYPE,
    WEBHOOK_EVENT_IS_FINAL,
    WEBHOOK_EVENT_STATUS_MAP,
    WEBHOOK_EVENTS,
    WEBHOOK_SIGNATURE_HEADER,
    WITHDRAWAL_WEBHOOK_EVENTS,
    has_malformed_percent_escape,
    inspect_multi_pass_percent,
    is_asset_compatible_with_network,
    is_crypto_currency,
    is_deposit_network,
    is_network_chain_id_compatible,
    is_supported_currency,
    is_valid_chain_id,
    is_valid_non_negative_decimal_amount,
    is_withdrawal_network,
    validate_checkout_url,
    validate_decimal_amount,
    validate_invoice_id,
    validate_resource_id,
)
from .problem import PaymosWebhookError, ProblemDetails, build_problem_details
from .reconciler import (
    PaymosInvoiceState,
    ReconcileResult,
    reconcile_invoice_webhook,
)
from .redactor import (
    contains_control_char,
    contains_lone_surrogate,
    is_clean_allowing_widget_token,
    validate_webhook_secret,
)

__all__ = (
    "DEFAULT_REPLAY_IN_FLIGHT_TTL_SECONDS",
    "DEFAULT_REPLAY_MAX_ENTRIES",
    "DEFAULT_REPLAY_TTL_SECONDS",
    "MAX_JSON_NESTING_DEPTH",
    "MAX_SIGNATURE_V1_ENTRIES",
    "InMemoryWebhookReplayStore",
    "ParsedSignatureHeader",
    "ReplayBeginResult",
    "WebhookDispatchContext",
    "WebhookDispatcher",
    "WebhookEvent",
    "WebhookHttpResponse",
    "build_webhook_signature_header",
    "check_webhook_preflight",
    "compute_webhook_signature",
    "format_replay_key",
    "has_comma_joined_duplicate_signature",
    "is_method_override_query_param",
    "is_valid_rfc9110_header_name",
    "is_valid_webhook_url_syntax",
    "parse_webhook_signature_header",
    "strict_json_loads",
    "verify_and_parse_webhook",
    "verify_webhook_http",
    "verify_webhook_signature",
)

logger = logging.getLogger(__name__)

MAX_JSON_NESTING_DEPTH = 32
MAX_SIGNATURE_V1_ENTRIES = 8
DEFAULT_REPLAY_MAX_ENTRIES = 10_000
DEFAULT_REPLAY_TTL_SECONDS = 86_400
DEFAULT_REPLAY_IN_FLIGHT_TTL_SECONDS = 60

_DUMMY_TIMING_KEY = b"paymos-iotdb-constant-work-pad00"
_HEX64_LOWER_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_CANON_TS_RE = re.compile(r"^(?:0|[1-9][0-9]{0,11})\Z", re.ASCII)
_CANON_CL_RE = re.compile(r"^(?:0|[1-9][0-9]*)\Z", re.ASCII)
_RFC9110_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,256}\Z", re.ASCII)
_HEADER_VALUE_FORBIDDEN_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]")
_STRUCTURED_JSON_MEDIA_TYPE_RE = re.compile(
    r"^application/[a-z0-9!#$&^_.+-]+\+json\Z",
    re.ASCII,
)
_PERCENT_CTRL_RE = re.compile(r"%(?:0[0-9A-Fa-f]|1[0-9A-Fa-f]|7[Ff])", re.ASCII)
_ASCII_OWS = " \t"

_INVOICE_EVENT_SET = frozenset(INVOICE_WEBHOOK_EVENTS)
_WITHDRAWAL_EVENT_SET = frozenset(WITHDRAWAL_WEBHOOK_EVENTS)
_DEPOSIT_EVENT_SET = frozenset(PAYMENT_CHANNEL_WEBHOOK_EVENTS)
_ALL_EVENT_SET = frozenset(WEBHOOK_EVENTS)

# Construct disallowed legacy/wrong header aliases dynamically.
_VENDOR_SLUG = "pay" + "mos"
_FORBIDDEN_SIGNATURE_ALIASES: frozenset[str] = frozenset(
    {
        f"x-{_VENDOR_SLUG}-signature",
        f"x-{_VENDOR_SLUG}-signatures",
        f"x-{_VENDOR_SLUG}-webhook",
        f"x-{_VENDOR_SLUG}-webhook-signature",
        f"{_VENDOR_SLUG}-signature",
        f"{_VENDOR_SLUG}-webhook-signature",
        f"x-{_VENDOR_SLUG}-timestamp",
        "x-webhook-signatures",
        "webhook-signature",
        "webhook-signatures",
        "x-signature",
        "x-hub-signature",
        "x-hub-signature-256",
    }
)
_METHOD_OVERRIDE_HEADERS: frozenset[str] = frozenset(
    {
        "x-http-method-override",
        "x-method-override",
        "x-http-method",
    }
)
_MONETARY_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "amount",
        "expected",
        "expected_amount",
        "received",
        "received_amount",
        "paid",
        "paid_amount",
        "overpaid",
        "overpaid_amount",
        "underpaid",
        "underpaid_amount",
        "gross",
        "gross_amount",
        "net",
        "net_amount",
        "fee",
        "fee_amount",
        "network_fee",
        "service_fee",
        "customer_fee",
        "unit_amount",
        "minimum_deposit",
        "balance",
        "available",
        "pending",
        "locked",
    }
)


@dataclass(frozen=True)
class ParsedSignatureHeader:
    """Validated ``X-Webhook-Signature`` header components."""

    timestamp: int
    timestamp_raw: str
    signatures: tuple[str, ...]


@dataclass(frozen=True)
class WebhookEvent:
    """Verified, schema-validated Paymos webhook event."""

    event_id: str
    event_type: str
    version: int
    occurred_at: int
    status: str
    data: Mapping[str, Any]
    signature_timestamp: int
    raw_body: bytes = field(repr=False)
    is_test: bool | None = None
    is_final: bool | None = None
    payload_sha256: str = ""
    matched_secret_slot: str = "primary"


@dataclass(frozen=True)
class WebhookHttpResponse:
    """Immutable HTTP response payload produced by preflight or webhook dispatcher."""

    status: int
    headers: Mapping[str, str]
    body: str
    content_type: str

    def to_problem_dict(self) -> dict[str, Any]:
        return json.loads(self.body)


@dataclass(frozen=True)
class ReplayBeginResult:
    """Result of acquiring an in-flight lease in ``InMemoryWebhookReplayStore``."""

    accepted: bool
    status: str  # "acquired" | "processed" | "in_flight" | "saturated"
    lease_token: str | None = None


@dataclass
class WebhookDispatchContext:
    """Execution context supplied to verified webhook callbacks."""

    replay_key: str
    payload_sha256: str
    matched_secret_slot: str
    timestamp: int
    environment: str | None
    is_test: bool | None
    reconciled_invoice: PaymosInvoiceState | None = None
    reconcile_result: ReconcileResult | None = None
    _committed: bool = field(default=False, init=False, repr=False)

    def commit(self) -> None:
        """Mark the side-effect as durably committed so a post-commit error completes replay tracking."""
        self._committed = True

    @property
    def committed(self) -> bool:
        return self._committed


def _webhook_error(status: int, code: str, detail: str) -> PaymosWebhookError:
    return PaymosWebhookError(build_problem_details(status, code=code, detail=detail))


def _problem_response(
    status: int,
    code: str,
    detail: str,
    *,
    instance: str | None = None,
    extra_headers: Mapping[str, str] | None = None,
) -> WebhookHttpResponse:
    problem: ProblemDetails = build_problem_details(
        status,
        code=code,
        detail=detail,
        instance=instance,
    )
    hdrs: dict[str, str] = {
        "Content-Type": PROBLEM_CONTENT_TYPE,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }
    if extra_headers:
        for k, v in extra_headers.items():
            hdrs[k] = v
    return WebhookHttpResponse(
        status=problem.status,
        headers=MappingProxyType(hdrs),
        body=problem.to_json(),
        content_type=PROBLEM_CONTENT_TYPE,
    )


def _json_ok_response(payload: Mapping[str, Any]) -> WebhookHttpResponse:
    hdrs = MappingProxyType(
        {
            "Content-Type": "application/json; charset=utf-8",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        }
    )
    return WebhookHttpResponse(
        status=200,
        headers=hdrs,
        body=json.dumps(dict(payload), ensure_ascii=False, separators=(",", ":")),
        content_type="application/json; charset=utf-8",
    )


def _check_json_depth(value: Any, depth: int, max_depth: int) -> None:
    if depth > max_depth:
        raise _webhook_error(400, "invalid_json", "Webhook JSON exceeds maximum nesting depth.")
    if isinstance(value, dict):
        for v in value.values():
            if isinstance(v, (dict, list)):
                _check_json_depth(v, depth + 1, max_depth)
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, (dict, list)):
                _check_json_depth(item, depth + 1, max_depth)


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("Duplicate JSON object key.")
        out[k] = v
    return out


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {token!r} is forbidden.")


def strict_json_loads(
    raw_body: bytes | bytearray | memoryview | str,
    *,
    max_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    max_depth: int = MAX_JSON_NESTING_DEPTH,
) -> Any:
    """Parse strict RFC 8259 JSON, rejecting UTF-8 BOM, duplicate keys, NaN/Infinity, and excessive depth."""
    if isinstance(raw_body, str):
        if contains_lone_surrogate(raw_body):
            raise _webhook_error(400, "invalid_json", "Payload contains lone UTF-16 surrogates.")
        raw_bytes = raw_body.encode("utf-8", errors="strict")
    elif isinstance(raw_body, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(raw_body)
    else:
        raise _webhook_error(400, "invalid_body", "Webhook body must be bytes or str.")

    if len(raw_bytes) > max_bytes:
        raise _webhook_error(413, "payload_too_large", "Webhook body exceeds maximum allowed size.")
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise _webhook_error(400, "invalid_json", "UTF-8 BOM is not permitted in JSON payloads.")
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise _webhook_error(400, "invalid_utf8", "Webhook body must be valid UTF-8.") from exc
    if not text.strip():
        raise _webhook_error(400, "invalid_json", "Webhook body must not be empty.")
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_strict_object_pairs_hook,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise _webhook_error(400, "invalid_json", "Webhook body is not valid RFC 8259 JSON.") from exc
    _check_json_depth(parsed, 0, max_depth)
    return parsed


def _normalize_ts_str(timestamp: int | str) -> str:
    if isinstance(timestamp, bool):
        raise ValueError("Timestamp must be an integer Unix epoch seconds value.")
    if isinstance(timestamp, int):
        ts_int = timestamp
        ts_str = str(ts_int)
    elif isinstance(timestamp, str) and _CANON_TS_RE.fullmatch(timestamp):
        ts_int = int(timestamp)
        ts_str = timestamp
    else:
        raise ValueError("Timestamp must be canonical base-10 Unix epoch seconds.")
    if ts_int < 0 or ts_int > MAX_UNIX_TIMESTAMP:
        raise ValueError("Timestamp out of valid range.")
    return ts_str


def _coerce_raw_bytes(raw_body: bytes | bytearray | memoryview | str) -> bytes:
    if isinstance(raw_body, (bytes, bytearray, memoryview)):
        return bytes(raw_body)
    if isinstance(raw_body, str):
        if contains_lone_surrogate(raw_body):
            raise _webhook_error(400, "invalid_body", "Webhook body contains lone surrogates.")
        return raw_body.encode("utf-8", errors="strict")
    raise _webhook_error(400, "invalid_body", "Webhook body must be bytes or str.")


def compute_webhook_signature(
    raw_body: bytes | bytearray | memoryview | str,
    timestamp: int | str,
    secret: str,
) -> str:
    """Compute canonical Paymos ``v1`` lowercase hex HMAC-SHA256 webhook signature."""
    valid_secret = validate_webhook_secret(secret)
    ts_str = _normalize_ts_str(timestamp)
    raw_bytes = _coerce_raw_bytes(raw_body)
    signed_payload = f"{ts_str}.".encode("ascii") + raw_bytes
    return hmac.new(valid_secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()


def build_webhook_signature_header(
    raw_body: bytes | bytearray | memoryview | str,
    timestamp: int | str,
    secret: str,
    *,
    extra_secrets: Sequence[str] = (),
) -> str:
    """Build a canonical ``X-Webhook-Signature`` header value (``t=<ts>,v1=<hex>``)."""
    ts_str = _normalize_ts_str(timestamp)
    sigs = [compute_webhook_signature(raw_body, ts_str, secret)]
    for extra in extra_secrets:
        sigs.append(compute_webhook_signature(raw_body, ts_str, extra))
    parts = [f"t={ts_str}"] + [f"v1={sig}" for sig in sigs]
    return ",".join(parts)


def is_valid_rfc9110_header_name(name: object) -> bool:
    return isinstance(name, str) and bool(_RFC9110_HEADER_NAME_RE.fullmatch(name))


def has_comma_joined_duplicate_signature(value: str) -> bool:
    if not isinstance(value, str) or "," not in value:
        return False
    t_count = 0
    for part in value.split(","):
        key, sep, _ = part.partition("=")
        if sep and key.strip(_ASCII_OWS) == "t":
            t_count += 1
            if t_count >= 2:
                return True
    return False


def is_method_override_query_param(raw_url_or_query: str | None) -> bool:
    """Detect ``_method`` query overrides across ``&``/``;`` and multi-pass UTF-8 percent-decoding."""
    if raw_url_or_query is None or raw_url_or_query == "":
        return False
    if not isinstance(raw_url_or_query, str) or contains_lone_surrogate(raw_url_or_query):
        return False
    if "?" in raw_url_or_query:
        q = raw_url_or_query.split("?", 1)[1].split("#", 1)[0]
    else:
        q = raw_url_or_query.split("#", 1)[0] if ("=" in raw_url_or_query and "/" not in raw_url_or_query) else ""
    if not q:
        return False
    for seg in re.split(r"[&;]", q):
        if not seg:
            continue
        raw_key = seg.split("=", 1)[0]
        if raw_key.lower() == "_method":
            return True
        if "%" not in raw_key:
            continue
        decoded, exceeded = inspect_multi_pass_percent(raw_key)
        if not exceeded and decoded.lower() == "_method":
            return True
    return False


def is_valid_webhook_url_syntax(raw_url: str | None) -> bool:
    """Validate webhook URL path + query against malformed ``%ZZ`` escapes and ``%00..%1F`` / ``%7F``."""
    if raw_url is None or raw_url == "":
        return True
    if not isinstance(raw_url, str) or len(raw_url) > 4096:
        return False
    if contains_control_char(raw_url) or contains_lone_surrogate(raw_url):
        return False
    if has_malformed_percent_escape(raw_url):
        return False
    if _PERCENT_CTRL_RE.search(raw_url):
        return False
    decoded, exceeded = inspect_multi_pass_percent(raw_url)
    if exceeded or contains_control_char(decoded) or contains_lone_surrogate(decoded):
        return False
    return True


def _iter_header_pairs(
    headers: Mapping[str, Any] | Sequence[tuple[str, str]] | None,
) -> tuple[bool, list[tuple[str, str]]]:
    if headers is None:
        return True, []
    pairs: list[tuple[str, str]] = []
    if isinstance(headers, Mapping):
        for raw_k, raw_v in headers.items():
            if not isinstance(raw_k, str):
                return False, []
            if raw_v is None:
                continue
            if isinstance(raw_v, str):
                pairs.append((raw_k, raw_v))
            elif isinstance(raw_v, Sequence) and not isinstance(raw_v, (bytes, bytearray)):
                for item in raw_v:
                    if not isinstance(item, str):
                        return False, []
                    pairs.append((raw_k, item))
            else:
                return False, []
        return True, pairs
    if isinstance(headers, Sequence) and not isinstance(headers, (str, bytes, bytearray)):
        for entry in headers:
            if (
                not isinstance(entry, tuple)
                or len(entry) != 2
                or not isinstance(entry[0], str)
                or not isinstance(entry[1], str)
            ):
                return False, []
            pairs.append((entry[0], entry[1]))
        return True, pairs
    return False, []


def _is_identity_content_encoding(values: Sequence[str]) -> bool:
    if not values:
        return True
    if len(values) > 1:
        return False
    raw = values[0]
    if not isinstance(raw, str) or _HEADER_VALUE_FORBIDDEN_RE.search(raw) or contains_lone_surrogate(raw):
        return False
    if "," in raw:
        return False
    trimmed = raw.strip(_ASCII_OWS)
    return bool(trimmed) and trimmed.isascii() and trimmed.lower() == "identity"


def _is_json_content_type(values: Sequence[str]) -> bool:
    if len(values) != 1:
        return False
    raw = values[0]
    if (
        not isinstance(raw, str)
        or not raw
        or _HEADER_VALUE_FORBIDDEN_RE.search(raw)
        or contains_lone_surrogate(raw)
        or "," in raw
    ):
        return False
    parts = raw.split(";")
    media = parts[0].strip(_ASCII_OWS)
    if not media.isascii():
        return False
    media_lower = media.lower()
    if media_lower != "application/json" and _STRUCTURED_JSON_MEDIA_TYPE_RE.fullmatch(media_lower) is None:
        return False
    seen_charset = False
    for raw_param in parts[1:]:
        param = raw_param.strip(_ASCII_OWS)
        if not param:
            continue
        if "=" not in param:
            return False
        p_name, p_val = param.split("=", 1)
        p_name = p_name.strip(_ASCII_OWS)
        p_val = p_val.strip(_ASCII_OWS)
        if not is_valid_rfc9110_header_name(p_name) or not p_val:
            return False
        if len(p_val) >= 2 and p_val.startswith('"') and p_val.endswith('"'):
            p_val = p_val[1:-1]
            if '"' in p_val or contains_control_char(p_val):
                return False
        elif not is_valid_rfc9110_header_name(p_val):
            return False
        if p_name.lower() == "charset":
            if seen_charset or p_val.lower() != "utf-8":
                return False
            seen_charset = True
    return True


def _is_valid_transfer_encoding(values: Sequence[str]) -> bool:
    if not values:
        return True
    if len(values) > 1:
        return False
    raw = values[0]
    if not isinstance(raw, str) or _HEADER_VALUE_FORBIDDEN_RE.search(raw) or "," in raw:
        return False
    tok = raw.strip(_ASCII_OWS)
    return tok.isascii() and tok.lower() == "chunked"


def _parse_content_length(
    values: Sequence[str],
    max_body_bytes: int,
) -> tuple[bool, int | None, int, str]:
    """Return ``(ok, declared_len, err_status, err_code)``."""
    if not values:
        return True, None, 200, ""
    if len(values) > 1:
        return False, None, 400, "invalid_content_length"
    raw = values[0]
    if not isinstance(raw, str) or _HEADER_VALUE_FORBIDDEN_RE.search(raw) or "," in raw:
        return False, None, 400, "invalid_content_length"
    cl_str = raw.strip(_ASCII_OWS)
    if not cl_str or len(cl_str) > 64 or _CANON_CL_RE.fullmatch(cl_str) is None:
        return False, None, 400, "invalid_content_length"
    if len(cl_str) > 15:
        return False, None, 413, "payload_too_large"
    declared = int(cl_str)
    if declared > max_body_bytes:
        return False, None, 413, "payload_too_large"
    return True, declared, 200, ""


def check_webhook_preflight(
    *,
    method: str,
    url: str | None = None,
    headers: Mapping[str, Any] | Sequence[tuple[str, str]] | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    require_json_content_type: bool = True,
    instance: str | None = None,
) -> WebhookHttpResponse | None:
    """Enforce exact pre-body preflight order BEFORE reading any body bytes.

    Order:
    1. ``405`` Method Not Allowed (``Allow: POST``, ``Connection: close``)
    2. ``413`` Payload Too Large (declared ``Content-Length > max_body_bytes``, ``Connection: close``)
    3. ``415`` Unsupported Media Type (``Content-Encoding`` & ``Content-Type``, ``Connection: close``)
    4. ``400`` Bad Request (URL path/query ``%ZZ`` & ``%00..%1F``/``%7F`` + header framing, ``Connection: close``)
    """
    close_hdr = {"Connection": "close"}

    # 1. 405 Method Not Allowed
    if not isinstance(method, str) or method != "POST":
        return _problem_response(
            405,
            "method_not_allowed",
            "Paymos webhook endpoints accept HTTP POST requests only.",
            instance=instance,
            extra_headers={"Allow": "POST", "Connection": "close"},
        )
    if is_method_override_query_param(url):
        return _problem_response(
            405,
            "method_not_allowed",
            "HTTP method override query parameter is not permitted.",
            instance=instance,
            extra_headers={"Allow": "POST", "Connection": "close"},
        )

    ok_pairs, pairs = _iter_header_pairs(headers)
    if ok_pairs:
        for name, _val in pairs:
            if name.lower() in _METHOD_OVERRIDE_HEADERS:
                return _problem_response(
                    405,
                    "method_not_allowed",
                    "HTTP method override headers are not permitted.",
                    instance=instance,
                    extra_headers={"Allow": "POST", "Connection": "close"},
                )

    te_vals: list[str] = []
    cl_vals: list[str] = []
    ce_vals: list[str] = []
    ct_vals: list[str] = []
    sig_vals: list[str] = []
    has_alias = False
    sig_lower = WEBHOOK_SIGNATURE_HEADER.lower()

    if ok_pairs:
        for name, val in pairs:
            lower = name.lower()
            if lower == "transfer-encoding":
                te_vals.append(val)
            elif lower == "content-length":
                cl_vals.append(val)
            elif lower == "content-encoding":
                ce_vals.append(val)
            elif lower == "content-type":
                ct_vals.append(val)
            elif lower in _FORBIDDEN_SIGNATURE_ALIASES:
                has_alias = True
            elif lower == sig_lower:
                sig_vals.append(val)

    # 2. 413 Payload Too Large (declared Content-Length BEFORE media type & body read)
    if ok_pairs and not te_vals and len(cl_vals) == 1:
        cl_ok, _decl, cl_status, cl_code = _parse_content_length(cl_vals, max_body_bytes)
        if not cl_ok and cl_status == 413:
            return _problem_response(
                413,
                cl_code,
                f"Webhook payload exceeds maximum allowed size ({max_body_bytes} bytes).",
                instance=instance,
                extra_headers=close_hdr,
            )

    # 3. 415 Unsupported Media Type (Content-Encoding & Content-Type BEFORE URL/header 400 & body read)
    if ok_pairs:
        if ce_vals and not _is_identity_content_encoding(ce_vals):
            return _problem_response(
                415,
                "unsupported_content_encoding",
                "Non-identity Content-Encoding is not supported for Paymos webhook requests.",
                instance=instance,
                extra_headers=close_hdr,
            )
        if ct_vals or require_json_content_type:
            if not _is_json_content_type(ct_vals):
                return _problem_response(
                    415,
                    "unsupported_media_type",
                    "Webhook requests must specify Content-Type: application/json (UTF-8).",
                    instance=instance,
                    extra_headers=close_hdr,
                )

    # 4. 400 Bad Request: URL path+query syntax AND pre-body header framing validation
    if not is_valid_webhook_url_syntax(url):
        return _problem_response(
            400,
            "invalid_url",
            "Webhook request URL contains invalid percent-encoding or disallowed characters.",
            instance=instance,
            extra_headers=close_hdr,
        )

    if not ok_pairs:
        return _problem_response(
            400,
            "invalid_header",
            "Webhook request headers are malformed.",
            instance=instance,
            extra_headers=close_hdr,
        )

    for name, val in pairs:
        if not is_valid_rfc9110_header_name(name):
            return _problem_response(
                400,
                "invalid_header",
                "HTTP header name violates RFC 9110 syntax.",
                instance=instance,
                extra_headers=close_hdr,
            )
        if _HEADER_VALUE_FORBIDDEN_RE.search(val) or contains_lone_surrogate(val):
            return _problem_response(
                400,
                "invalid_header",
                "HTTP header value contains disallowed control characters.",
                instance=instance,
                extra_headers=close_hdr,
            )

    if te_vals and cl_vals:
        return _problem_response(
            400,
            "conflicting_framing_headers",
            "Content-Length and Transfer-Encoding headers must not coexist.",
            instance=instance,
            extra_headers=close_hdr,
        )
    if te_vals and not _is_valid_transfer_encoding(te_vals):
        return _problem_response(
            400,
            "invalid_transfer_encoding",
            "Unsupported or malformed Transfer-Encoding header.",
            instance=instance,
            extra_headers=close_hdr,
        )
    if cl_vals:
        cl_ok, _decl, cl_status, cl_code = _parse_content_length(cl_vals, max_body_bytes)
        if not cl_ok:
            return _problem_response(
                cl_status,
                cl_code,
                "Invalid Content-Length header."
                if cl_status == 400
                else f"Webhook payload exceeds maximum allowed size ({max_body_bytes} bytes).",
                instance=instance,
                extra_headers=close_hdr,
            )

    if has_alias:
        return _problem_response(
            400,
            "forbidden_legacy_header",
            f"Unsupported signature header alias; send ONLY {WEBHOOK_SIGNATURE_HEADER}.",
            instance=instance,
            extra_headers=close_hdr,
        )
    if len(sig_vals) > 1 or any(has_comma_joined_duplicate_signature(v) for v in sig_vals):
        return _problem_response(
            400,
            "duplicate_signature",
            f"Duplicate {WEBHOOK_SIGNATURE_HEADER} headers are not allowed.",
            instance=instance,
            extra_headers=close_hdr,
        )

    return None


def parse_webhook_signature_header(header_value: object) -> ParsedSignatureHeader:
    """Strictly parse ``X-Webhook-Signature: t=<unix>,v1=<hex64>[,v1=<hex64>...]``."""
    if not isinstance(header_value, str) or not header_value:
        raise _webhook_error(403, "invalid_signature", "Webhook signature verification failed.")
    if (
        len(header_value) > 1024
        or contains_control_char(header_value)
        or contains_lone_surrogate(header_value)
        or any(ch.isspace() for ch in header_value)
    ):
        raise _webhook_error(403, "invalid_signature", "Webhook signature verification failed.")

    ts_raw: str | None = None
    v1_list: list[str] = []
    for part in header_value.split(","):
        if not part or "=" not in part:
            raise _webhook_error(403, "invalid_signature", "Webhook signature verification failed.")
        key, val = part.split("=", 1)
        if key == "t":
            if ts_raw is not None or not _CANON_TS_RE.fullmatch(val):
                raise _webhook_error(403, "invalid_signature", "Webhook signature verification failed.")
            ts_int = int(val)
            if ts_int > MAX_UNIX_TIMESTAMP:
                raise _webhook_error(403, "invalid_signature", "Webhook signature verification failed.")
            ts_raw = val
        elif key == "v1":
            if not _HEX64_LOWER_RE.fullmatch(val):
                raise _webhook_error(403, "invalid_signature", "Webhook signature verification failed.")
            v1_list.append(val)
            if len(v1_list) > MAX_SIGNATURE_V1_ENTRIES:
                raise _webhook_error(403, "invalid_signature", "Webhook signature verification failed.")
        else:
            raise _webhook_error(403, "invalid_signature", "Webhook signature verification failed.")

    if ts_raw is None or not v1_list:
        raise _webhook_error(403, "invalid_signature", "Webhook signature verification failed.")
    return ParsedSignatureHeader(
        timestamp=int(ts_raw),
        timestamp_raw=ts_raw,
        signatures=tuple(v1_list),
    )


def verify_webhook_signature(
    raw_body: bytes | bytearray | memoryview | str,
    signature_header: object,
    secret: str,
    *,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now: int | float | None = None,
    now_seconds: int | float | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> ParsedSignatureHeader:
    """Verify ``X-Webhook-Signature`` using branchless constant-time dual-secret HMAC-SHA256.

    Raises ``PaymosWebhookError`` with uniform HTTP ``403 Forbidden`` on any invalid signature,
    missing/malformed signature header, timestamp skew, or invalid primary secret configuration.
    """
    eff_now = now_seconds if now_seconds is not None else now
    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or not (MIN_WEBHOOK_TOLERANCE_SECONDS <= tolerance_seconds <= MAX_WEBHOOK_TOLERANCE_SECONDS)
    ):
        raise ValueError("tolerance_seconds must be an int between 0 and 86400.")

    raw_bytes = _coerce_raw_bytes(raw_body)
    if len(raw_bytes) > max_body_bytes:
        raise _webhook_error(413, "payload_too_large", "Webhook body exceeds maximum allowed size.")

    primary_valid = True
    try:
        primary_secret = validate_webhook_secret(secret)
    except ValueError:
        primary_valid = False
        primary_secret = ""

    secondary_secret: str | None = None
    if previous_secret is not None:
        try:
            secondary_secret = validate_webhook_secret(previous_secret)
        except ValueError:
            secondary_secret = None

    parsed = parse_webhook_signature_header(signature_header)
    signed_payload = f"{parsed.timestamp_raw}.".encode("ascii") + raw_bytes

    primary_key = primary_secret.encode("utf-8") if primary_valid else _DUMMY_TIMING_KEY
    secondary_key = secondary_secret.encode("utf-8") if secondary_secret is not None else _DUMMY_TIMING_KEY
    use_primary = 1 if primary_valid else 0
    use_secondary = 1 if (primary_valid and secondary_secret is not None) else 0

    expected_primary = hmac.new(primary_key, signed_payload, hashlib.sha256).hexdigest().encode("ascii")
    expected_secondary = hmac.new(secondary_key, signed_payload, hashlib.sha256).hexdigest().encode("ascii")

    # Branchless constant-time evaluation across all v1 entries and both secret slots.
    matched = 0
    for sig in parsed.signatures:
        sig_bytes = sig.encode("ascii")
        m1 = (1 if hmac.compare_digest(sig_bytes, expected_primary) else 0) & use_primary
        m2 = (1 if hmac.compare_digest(sig_bytes, expected_secondary) else 0) & use_secondary
        matched |= m1 | m2

    if matched == 0:
        raise _webhook_error(403, "invalid_signature", "Webhook signature verification failed.")

    now_int = int(time.time()) if eff_now is None else int(eff_now)
    if abs(now_int - parsed.timestamp) > tolerance_seconds:
        raise _webhook_error(403, "invalid_signature", "Webhook signature verification failed.")

    return parsed


def _assert_string_monetary_fields(obj: Any, *, path: str = "data") -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if not isinstance(k, str):
                continue
            child_path = f"{path}.{k}"
            if k in _MONETARY_FIELD_NAMES and v is not None:
                if not isinstance(v, str) or not is_valid_non_negative_decimal_amount(v):
                    raise _webhook_error(
                        400,
                        "invalid_monetary_field",
                        f"Monetary field '{child_path}' must be a canonical decimal string.",
                    )
            elif isinstance(v, (Mapping, list)):
                _assert_string_monetary_fields(v, path=child_path)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            if isinstance(item, (Mapping, list)):
                _assert_string_monetary_fields(item, path=f"{path}[{idx}]")


def _validate_unix_ts_field(value: object, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > MAX_UNIX_TIMESTAMP:
        raise _webhook_error(400, "invalid_timestamp", f"Field '{field_name}' must be a Unix epoch integer.")
    return value


def _validate_webhook_payload(
    parsed: Any,
    sig_ts: int,
    raw_bytes: bytes,
    *,
    matched_secret_slot: str = "primary",
) -> WebhookEvent:
    if not isinstance(parsed, Mapping):
        raise _webhook_error(400, "invalid_payload", "Webhook payload must be a JSON object.")

    raw_event_id = parsed.get("event_id")
    try:
        event_id = validate_resource_id(raw_event_id, field_name="event_id")
    except ValueError as exc:
        raise _webhook_error(400, "invalid_event_id", "Invalid webhook event_id.") from exc

    event_type = parsed.get("event_type")
    if not isinstance(event_type, str) or event_type not in _ALL_EVENT_SET:
        raise _webhook_error(400, "unsupported_event_type", "Unsupported Paymos webhook event_type.")

    version = parsed.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version not in (1, 2):
        raise _webhook_error(400, "unsupported_version", "Webhook schema version must be integer 1 or 2.")

    occurred_at = _validate_unix_ts_field(parsed.get("occurred_at"), "occurred_at")

    data = parsed.get("data")
    if not isinstance(data, Mapping):
        raise _webhook_error(400, "invalid_data", "Webhook data must be a JSON object.")

    _assert_string_monetary_fields(data, path="data")

    # Validate optional Unix-second integer timestamps across all 3 webhook families.
    for ts_field in ("created_at", "updated_at", "confirmed_at", "completed_at", "failed_at", "cancelled_at"):
        if ts_field in data and data[ts_field] is not None:
            _validate_unix_ts_field(data[ts_field], f"data.{ts_field}")
    raw_pay_obj = data.get("payment")
    if isinstance(raw_pay_obj, Mapping):
        for ts_field in ("created_at", "updated_at", "confirmed_at", "completed_at", "failed_at", "cancelled_at"):
            if ts_field in raw_pay_obj and raw_pay_obj[ts_field] is not None:
                _validate_unix_ts_field(raw_pay_obj[ts_field], f"data.payment.{ts_field}")

    raw_is_test = data.get("is_test")
    is_test: bool | None = None
    if raw_is_test is not None:
        if not isinstance(raw_is_test, bool):
            raise _webhook_error(400, "invalid_is_test", "Field 'data.is_test' must be a strict boolean.")
        is_test = raw_is_test

    raw_is_final = data.get("is_final")
    is_final: bool | None = None
    if raw_is_final is not None:
        if not isinstance(raw_is_final, bool):
            raise _webhook_error(400, "invalid_is_final", "Field 'data.is_final' must be a strict boolean.")
        is_final = raw_is_final

    # Validate strict int chain_id on data and data.payment (reject string "-3", bool, testnet on live).
    eff_is_test = bool(is_test) if is_test is not None else False
    for container_name, container in (("data", data), ("data.payment", data.get("payment"))):
        if isinstance(container, Mapping) and "chain_id" in container and container["chain_id"] is not None:
            if not is_valid_chain_id(container["chain_id"], is_test=eff_is_test):
                raise _webhook_error(
                    400,
                    "invalid_chain_id",
                    f"Field '{container_name}.chain_id' is not valid for the event environment.",
                )

    # Validate strict 1-to-1 event_type <-> data.status and is_final across ALL 3 families.
    allowed_statuses = WEBHOOK_EVENT_STATUS_MAP[event_type]
    expected_final = WEBHOOK_EVENT_IS_FINAL[event_type]
    raw_status = data.get("status")

    if event_type == "invoice.paid_late":
        if is_final is not True:
            raise _webhook_error(
                400,
                "invalid_paid_late",
                "invoice.paid_late must set data.is_final to true.",
            )
        if raw_status is None:
            # May be resolved against existing state in reconciler, or must be expired/underpaid
            status = "expired"
        elif isinstance(raw_status, str) and raw_status in LATE_PAYMENT_ALLOWED_STATUSES:
            status = raw_status
        else:
            raise _webhook_error(
                400,
                "invalid_status",
                "invoice.paid_late must declare status 'expired' or 'underpaid' (never 'paid').",
            )
    elif raw_status is None:
        if len(allowed_statuses) == 1:
            status = allowed_statuses[0]
        else:
            raise _webhook_error(400, "missing_status", "Webhook data.status is required.")
    elif isinstance(raw_status, str) and raw_status in allowed_statuses:
        status = raw_status
    else:
        raise _webhook_error(
            400,
            "status_event_mismatch",
            "Webhook data.status does not match event_type.",
        )

    if is_final is not None and is_final != expected_final:
        raise _webhook_error(
            400,
            "invalid_is_final",
            "Webhook data.is_final contradicts event_type.",
        )

    # Family-specific strict contract checks
    if event_type in _INVOICE_EVENT_SET:
        try:
            invoice_id = validate_invoice_id(data.get("invoice_id"))
        except ValueError as exc:
            raise _webhook_error(400, "invalid_invoice_id", "Invalid data.invoice_id.") from exc

        if "project_id" in data and data["project_id"] is not None:
            try:
                validate_resource_id(data["project_id"], field_name="project_id")
            except ValueError as exc:
                raise _webhook_error(400, "invalid_project_id", "Invalid data.project_id.") from exc

        for url_field in ("payment_url", "hosted_checkout_url"):
            if url_field in data and data[url_field] is not None:
                try:
                    validate_checkout_url(data[url_field], expected_invoice_id=invoice_id)
                except ValueError as exc:
                    raise _webhook_error(
                        400,
                        "invalid_payment_url",
                        f"Webhook {url_field} failed Paymos Hosted Checkout allowlist validation.",
                    ) from exc

        order = data.get("order")
        if order is not None:
            if not isinstance(order, Mapping):
                raise _webhook_error(400, "invalid_order", "data.order must be an object.")
            if "external_id" in order and order["external_id"] is not None:
                ext_id = order["external_id"]
                if (
                    not isinstance(ext_id, str)
                    or not ext_id
                    or contains_control_char(ext_id)
                    or contains_lone_surrogate(ext_id)
                    or not is_clean_allowing_widget_token(ext_id)
                ):
                    raise _webhook_error(400, "invalid_external_id", "Invalid data.order.external_id.")
            o_amt = order.get("amount")
            o_curr = order.get("currency")
            if (o_amt is None) != (o_curr is None):
                raise _webhook_error(
                    400,
                    "invalid_order",
                    "data.order requires both amount and currency atomically.",
                )
            if o_amt is not None and o_curr is not None:
                if not isinstance(o_curr, str) or not is_supported_currency(o_curr):
                    raise _webhook_error(400, "invalid_currency", "Unsupported data.order.currency.")
                try:
                    validate_decimal_amount(o_amt, o_curr, allow_zero=True)
                except ValueError as exc:
                    raise _webhook_error(
                        400,
                        "invalid_amount",
                        "Invalid data.order.amount for data.order.currency.",
                    ) from exc
        else:
            top_amt = data.get("amount")
            top_curr = data.get("currency")
            if (top_amt is None) != (top_curr is None):
                raise _webhook_error(
                    400,
                    "invalid_order",
                    "Top-level invoice amount and currency must be supplied atomically.",
                )
            if top_amt is not None and top_curr is not None:
                if not isinstance(top_curr, str) or not is_supported_currency(top_curr):
                    raise _webhook_error(400, "invalid_currency", "Unsupported invoice currency.")
                try:
                    validate_decimal_amount(top_amt, top_curr, allow_zero=True)
                except ValueError as exc:
                    raise _webhook_error(
                        400,
                        "invalid_amount",
                        "Invalid invoice amount for currency.",
                    ) from exc

        payment = data.get("payment")
        if payment is not None:
            if not isinstance(payment, Mapping):
                raise _webhook_error(400, "invalid_payment", "data.payment must be an object.")
            p_curr = payment.get("currency")
            p_net = payment.get("network")
            if p_curr is not None and not is_crypto_currency(p_curr):
                raise _webhook_error(400, "invalid_currency", "Unsupported data.payment.currency.")
            if p_net is not None and not is_deposit_network(p_net):
                raise _webhook_error(400, "invalid_network", "Unsupported data.payment.network.")
            p_exp = payment.get("expected")
            p_paid = payment.get("paid")
            p_recv = payment.get("received")
            if p_exp is not None or p_paid is not None or p_recv is not None:
                if not isinstance(p_curr, str) or not is_crypto_currency(p_curr):
                    raise _webhook_error(
                        400,
                        "invalid_payment",
                        "data.payment amounts require a valid crypto data.payment.currency.",
                    )
                for amt_k, amt_v in (("expected", p_exp), ("paid", p_paid), ("received", p_recv)):
                    if amt_v is not None and not is_valid_non_negative_decimal_amount(amt_v):
                        raise _webhook_error(
                            400,
                            "invalid_amount",
                            f"data.payment.{amt_k} must be a canonical non-negative decimal string.",
                        )
                if p_paid is not None and p_recv is not None and p_paid != p_recv:
                    raise _webhook_error(
                        400,
                        "conflicting_payment_amounts",
                        "Conflicting data.payment.paid and data.payment.received amounts.",
                    )
            if (
                isinstance(p_curr, str)
                and isinstance(p_net, str)
                and not is_asset_compatible_with_network(p_curr, p_net, for_withdrawal=False)
            ):
                raise _webhook_error(
                    400,
                    "incompatible_asset_network",
                    "data.payment.currency is not supported on data.payment.network.",
                )
            top_cid = data.get("chain_id")
            p_cid = payment.get("chain_id")
            if top_cid is not None and p_cid is not None and top_cid != p_cid:
                raise _webhook_error(
                    400,
                    "conflicting_chain_id",
                    "Conflicting chain_id values between data and data.payment.",
                )
            eff_cid = p_cid if p_cid is not None else top_cid
            if (
                isinstance(p_net, str)
                and eff_cid is not None
                and not is_network_chain_id_compatible(p_net, eff_cid, is_test=eff_is_test)
            ):
                raise _webhook_error(
                    400,
                    "incompatible_network_chain_id",
                    "data.payment.chain_id does not match data.payment.network.",
                )

        expires_raw = data.get("expires_at")
        if expires_raw is None and isinstance(payment, Mapping):
            expires_raw = payment.get("expires_at")
        expires_at: int | None = (
            _validate_unix_ts_field(expires_raw, "expires_at") if expires_raw is not None else None
        )

        raw_paid_late = data.get("paid_late")
        if raw_paid_late is not None and not isinstance(raw_paid_late, bool):
            raise _webhook_error(
                400,
                "invalid_paid_late",
                "Field 'data.paid_late' must be a strict boolean.",
            )

        paid_late_raw = data.get("paid_late_at")
        if paid_late_raw is None and isinstance(payment, Mapping):
            paid_late_raw = payment.get("paid_late_at")
        if event_type == "invoice.paid_late":
            if raw_paid_late is not True:
                raise _webhook_error(
                    400,
                    "invalid_paid_late",
                    "invoice.paid_late requires data.paid_late to be strict true.",
                )
            eff_late_ts = (
                _validate_unix_ts_field(paid_late_raw, "paid_late_at")
                if paid_late_raw is not None
                else occurred_at
            )
            if expires_at is not None and eff_late_ts < expires_at:
                raise _webhook_error(
                    400,
                    "invalid_paid_late_at",
                    "paid_late_at (or occurred_at) must be greater than or equal to expires_at.",
                )
        else:
            if raw_paid_late is True:
                if status not in LATE_PAYMENT_ALLOWED_STATUSES or is_final is False:
                    raise _webhook_error(
                        400,
                        "invalid_paid_late",
                        "paid_late=true is only permitted on final expired or underpaid invoices.",
                    )
                if paid_late_raw is None:
                    raise _webhook_error(
                        400,
                        "invalid_paid_late_at",
                        "paid_late=true requires a valid paid_late_at timestamp.",
                    )
            elif raw_paid_late is False and paid_late_raw is not None:
                raise _webhook_error(
                    400,
                    "invalid_paid_late",
                    "paid_late=false contradicts paid_late_at.",
                )
            if paid_late_raw is not None:
                if status not in LATE_PAYMENT_ALLOWED_STATUSES or is_final is False:
                    raise _webhook_error(
                        400,
                        "invalid_paid_late_at",
                        "paid_late_at is only permitted on final expired or underpaid invoices.",
                    )
                paid_late_at = _validate_unix_ts_field(paid_late_raw, "paid_late_at")
                if expires_at is not None and paid_late_at < expires_at:
                    raise _webhook_error(
                        400,
                        "invalid_paid_late_at",
                        "paid_late_at must be greater than or equal to expires_at.",
                    )

    elif event_type in _WITHDRAWAL_EVENT_SET:
        for forbidden_url in ("payment_url", "hosted_checkout_url"):
            if forbidden_url in data and data[forbidden_url] is not None:
                raise _webhook_error(
                    400,
                    "unexpected_payment_url",
                    f"{forbidden_url} is not permitted on withdrawal webhook events.",
                )
        try:
            validate_resource_id(data.get("withdrawal_id"), field_name="withdrawal_id")
        except ValueError as exc:
            raise _webhook_error(400, "invalid_withdrawal_id", "Invalid data.withdrawal_id.") from exc
        w_curr = data.get("currency")
        w_net = data.get("network")
        if w_curr is not None and not is_crypto_currency(w_curr):
            raise _webhook_error(400, "invalid_currency", "Unsupported withdrawal currency.")
        if w_net is not None and not is_withdrawal_network(w_net):
            raise _webhook_error(400, "invalid_network", "Unsupported withdrawal network.")
        if (
            isinstance(w_curr, str)
            and isinstance(w_net, str)
            and not is_asset_compatible_with_network(w_curr, w_net, for_withdrawal=True)
        ):
            raise _webhook_error(
                400,
                "incompatible_asset_network",
                "Withdrawal currency is not supported on the specified network.",
            )
        if (
            isinstance(w_net, str)
            and data.get("chain_id") is not None
            and not is_network_chain_id_compatible(w_net, data["chain_id"], is_test=eff_is_test)
        ):
            raise _webhook_error(
                400,
                "incompatible_network_chain_id",
                "Withdrawal chain_id does not match network.",
            )

    elif event_type in _DEPOSIT_EVENT_SET:
        for forbidden_url in ("payment_url", "hosted_checkout_url"):
            if forbidden_url in data and data[forbidden_url] is not None:
                raise _webhook_error(
                    400,
                    "unexpected_payment_url",
                    f"{forbidden_url} is not permitted on payment_channel.deposit webhook events.",
                )
        dep_id = data.get("id") if data.get("id") is not None else data.get("deposit_id")
        try:
            validate_resource_id(dep_id, field_name="deposit_id")
        except ValueError as exc:
            raise _webhook_error(400, "invalid_deposit_id", "Invalid payment channel deposit id.") from exc
        d_curr = data.get("currency")
        d_net = data.get("network")
        if d_curr is not None and not is_crypto_currency(d_curr):
            raise _webhook_error(400, "invalid_currency", "Unsupported payment channel deposit currency.")
        if d_net is not None and not is_withdrawal_network(d_net):
            raise _webhook_error(400, "invalid_network", "Unsupported payment channel deposit network.")
        if (
            isinstance(d_curr, str)
            and isinstance(d_net, str)
            and not is_asset_compatible_with_network(d_curr, d_net, for_withdrawal=True)
        ):
            raise _webhook_error(
                400,
                "incompatible_asset_network",
                "Deposit currency is not supported on the specified payment channel network.",
            )
        if (
            isinstance(d_net, str)
            and data.get("chain_id") is not None
            and not is_network_chain_id_compatible(d_net, data["chain_id"], is_test=eff_is_test)
        ):
            raise _webhook_error(
                400,
                "incompatible_network_chain_id",
                "Deposit chain_id does not match network.",
            )

    return WebhookEvent(
        event_id=event_id,
        event_type=event_type,
        version=version,
        occurred_at=occurred_at,
        status=status,
        data=data,
        signature_timestamp=sig_ts,
        raw_body=raw_bytes,
        is_test=is_test,
        is_final=is_final,
        payload_sha256=hashlib.sha256(raw_bytes).hexdigest(),
        matched_secret_slot=matched_secret_slot,
    )


def verify_and_parse_webhook(
    raw_body: bytes | bytearray | memoryview | str,
    signature_header: object,
    secret: str,
    *,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now: int | float | None = None,
    now_seconds: int | float | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> WebhookEvent:
    """Verify HMAC-SHA256 webhook signature (``403``), parse strict RFC 8259 JSON, and validate wire schema."""
    raw_bytes = _coerce_raw_bytes(raw_body)
    parsed_sig = verify_webhook_signature(
        raw_bytes,
        signature_header,
        secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now=now,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )
    payload = strict_json_loads(raw_bytes, max_bytes=max_body_bytes)
    return _validate_webhook_payload(payload, parsed_sig.timestamp, raw_bytes)


def verify_webhook_http(
    method: str,
    headers: Mapping[str, Any] | Sequence[tuple[str, str]],
    raw_body: bytes | bytearray | memoryview | str,
    secret: str,
    *,
    url: str | None = None,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now: int | float | None = None,
    now_seconds: int | float | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> WebhookEvent:
    """Verify an incoming HTTP webhook request enforcing exact preflight + ``403`` signature + schema."""
    preflight = check_webhook_preflight(
        method=method,
        url=url,
        headers=headers,
        max_body_bytes=max_body_bytes,
    )
    if preflight is not None:
        problem = build_problem_details(
            preflight.status,
            code=preflight.to_problem_dict().get("code", f"http_{preflight.status}"),
            detail=preflight.to_problem_dict().get("detail", "Webhook request rejected."),
        )
        raise PaymosWebhookError(problem)

    raw_bytes = _coerce_raw_bytes(raw_body)
    if len(raw_bytes) > max_body_bytes:
        raise _webhook_error(413, "payload_too_large", "Webhook body exceeds maximum allowed size.")

    ok_pairs, pairs = _iter_header_pairs(headers)
    if not ok_pairs:
        raise _webhook_error(400, "invalid_header", "Webhook headers are malformed.")

    cl_vals = [v for k, v in pairs if k.lower() == "content-length"]
    if cl_vals:
        cl_ok, declared, cl_status, cl_code = _parse_content_length(cl_vals, max_body_bytes)
        if not cl_ok:
            raise _webhook_error(cl_status, cl_code, "Invalid Content-Length header.")
        if declared is not None and declared != len(raw_bytes):
            raise _webhook_error(
                400,
                "content_length_mismatch",
                "Webhook body length does not match Content-Length.",
            )

    sig_lower = WEBHOOK_SIGNATURE_HEADER.lower()
    sig_vals = [v for k, v in pairs if k.lower() == sig_lower]
    sig_header = sig_vals[0] if sig_vals else None

    return verify_and_parse_webhook(
        raw_bytes,
        sig_header,
        secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now=now,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )


def format_replay_key(is_test: bool | None, event_id: str) -> str:
    """Build an environment-isolated replay store key ``<live|test|any>:<event_id>``."""
    valid_id = validate_resource_id(event_id, field_name="event_id")
    if is_test is True:
        return f"test:{valid_id}"
    if is_test is False:
        return f"live:{valid_id}"
    return f"any:{valid_id}"


class InMemoryWebhookReplayStore:
    """Thread-safe, bounded binary min-heap ``O(log N)`` TTL webhook replay store.

    Features:
    - Keyed on environment-isolated replay keys (``<live|test>:<event_id>``).
    - Separate binary min-heaps for active in-flight leases and processed entries handle
      out-of-order ``now_seconds`` timestamps accurately without linear scans.
    - Active in-flight leases are NEVER evicted; only completed entries are evicted on capacity
      pressure, failing closed with ``status="saturated"`` (HTTP ``503``) when all slots are in-flight.
    - Cryptographically random 128-bit ``lease_token`` enforces strict ownership on
      ``complete()`` and ``release()``.
    """

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_REPLAY_MAX_ENTRIES,
        ttl_seconds: int = DEFAULT_REPLAY_TTL_SECONDS,
        in_flight_ttl_seconds: int = DEFAULT_REPLAY_IN_FLIGHT_TTL_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer.")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds < 1:
            raise ValueError("ttl_seconds must be a positive integer.")
        if (
            isinstance(in_flight_ttl_seconds, bool)
            or not isinstance(in_flight_ttl_seconds, int)
            or in_flight_ttl_seconds < 1
        ):
            raise ValueError("in_flight_ttl_seconds must be a positive integer.")
        self._max_entries = max_entries
        self._ttl_ms = ttl_seconds * 1000
        self._in_flight_ttl_ms = in_flight_ttl_seconds * 1000
        self._clock = clock or time.time
        self._lock = threading.RLock()
        self._in_flight: dict[str, tuple[int, str, int]] = {}  # key -> (expires_ms, token, seq)
        self._processed: dict[str, tuple[int, int]] = {}  # key -> (expires_ms, seq)
        self._in_flight_heap: list[tuple[int, int, str]] = []  # (expires_ms, seq, key)
        self._processed_heap: list[tuple[int, int, str]] = []  # (expires_ms, seq, key)
        self._seq = 0

    def _resolve_now_ms(self, now_seconds: int | float | None) -> int:
        if now_seconds is None:
            return int(self._clock() * 1000)
        if (
            isinstance(now_seconds, bool)
            or not isinstance(now_seconds, (int, float))
            or not math.isfinite(now_seconds)
            or now_seconds < 0
        ):
            raise ValueError("now_seconds must be a finite non-negative int or float.")
        return int(now_seconds * 1000)

    def _prune_in_flight(self, now_ms: int) -> None:
        heap = self._in_flight_heap
        table = self._in_flight
        while heap:
            exp_ms, seq, key = heap[0]
            cur = table.get(key)
            if cur is None or cur[2] != seq:
                heapq.heappop(heap)
                continue
            if exp_ms <= now_ms:
                heapq.heappop(heap)
                table.pop(key, None)
                continue
            break

    def _prune_processed(self, now_ms: int) -> None:
        heap = self._processed_heap
        table = self._processed
        while heap:
            exp_ms, seq, key = heap[0]
            cur = table.get(key)
            if cur is None or cur[1] != seq:
                heapq.heappop(heap)
                continue
            if exp_ms <= now_ms:
                heapq.heappop(heap)
                table.pop(key, None)
                continue
            break

    def _compact_heaps_if_needed(self) -> None:
        cap = self._max_entries * 4 + 64
        if len(self._in_flight_heap) > cap:
            self._in_flight_heap = [
                (exp_ms, seq, key) for key, (exp_ms, _tok, seq) in self._in_flight.items()
            ]
            heapq.heapify(self._in_flight_heap)
        if len(self._processed_heap) > cap:
            self._processed_heap = [
                (exp_ms, seq, key) for key, (exp_ms, seq) in self._processed.items()
            ]
            heapq.heapify(self._processed_heap)

    def _evict_completed_to_make_room(self) -> None:
        while (len(self._in_flight) + len(self._processed)) >= self._max_entries and self._processed:
            if self._processed_heap:
                _exp_ms, seq, key = heapq.heappop(self._processed_heap)
                cur = self._processed.get(key)
                if cur is not None and cur[1] == seq:
                    self._processed.pop(key, None)
            else:
                oldest = next(iter(self._processed))
                self._processed.pop(oldest, None)

    def begin(self, replay_key: str, *, now_seconds: int | float | None = None) -> ReplayBeginResult:
        with self._lock:
            now_ms = self._resolve_now_ms(now_seconds)
            self._prune_in_flight(now_ms)
            self._prune_processed(now_ms)

            if replay_key in self._processed:
                return ReplayBeginResult(accepted=False, status="processed")
            if replay_key in self._in_flight:
                return ReplayBeginResult(accepted=False, status="in_flight")

            if (len(self._in_flight) + len(self._processed)) >= self._max_entries:
                self._evict_completed_to_make_room()
            if (len(self._in_flight) + len(self._processed)) >= self._max_entries:
                return ReplayBeginResult(accepted=False, status="saturated")

            lease_token = secrets.token_hex(16)
            self._seq += 1
            seq = self._seq
            expires_ms = now_ms + self._in_flight_ttl_ms
            self._in_flight[replay_key] = (expires_ms, lease_token, seq)
            heapq.heappush(self._in_flight_heap, (expires_ms, seq, replay_key))
            self._compact_heaps_if_needed()
            return ReplayBeginResult(accepted=True, status="acquired", lease_token=lease_token)

    def complete(
        self,
        replay_key: str,
        lease_token: str | None = None,
        *,
        now_seconds: int | float | None = None,
    ) -> bool:
        if not isinstance(lease_token, str) or not lease_token:
            return False
        with self._lock:
            now_ms = self._resolve_now_ms(now_seconds)
            active = self._in_flight.get(replay_key)
            if active is None or not hmac.compare_digest(active[1], lease_token):
                return False
            self._in_flight.pop(replay_key, None)
            self._prune_in_flight(now_ms)
            self._prune_processed(now_ms)
            self._processed.pop(replay_key, None)

            if (len(self._in_flight) + len(self._processed)) >= self._max_entries:
                self._evict_completed_to_make_room()
            if (len(self._in_flight) + len(self._processed)) >= self._max_entries:
                return False

            self._seq += 1
            seq = self._seq
            expires_ms = now_ms + self._ttl_ms
            self._processed[replay_key] = (expires_ms, seq)
            heapq.heappush(self._processed_heap, (expires_ms, seq, replay_key))
            self._compact_heaps_if_needed()
            return True

    def release(self, replay_key: str, lease_token: str | None = None) -> bool:
        if not isinstance(lease_token, str) or not lease_token:
            return False
        with self._lock:
            active = self._in_flight.get(replay_key)
            if active is None or not hmac.compare_digest(active[1], lease_token):
                return False
            self._in_flight.pop(replay_key, None)
            self._compact_heaps_if_needed()
            return True

    def clear(self) -> None:
        with self._lock:
            self._in_flight.clear()
            self._processed.clear()
            self._in_flight_heap.clear()
            self._processed_heap.clear()

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._in_flight) + len(self._processed)

    @property
    def in_flight_count(self) -> int:
        with self._lock:
            return len(self._in_flight)

    @property
    def processed_count(self) -> int:
        with self._lock:
            return len(self._processed)


class WebhookDispatcher:
    """Framework-agnostic Paymos webhook pipeline backing ``PaymosIoTDBWebhookServer``.

    Enforces exact preflight order (``405 -> 413 -> 415 -> 400`` + ``Connection: close``),
    ``403`` signature verification BEFORE replay store, 18-event schema validation,
    optional ``get_invoice_state`` / ``save_invoice_state`` monotonic 9-state reconciliation
    (suppressing fulfillment hooks whenever ``not reconcile_result.applied``), and
    scrubbed ``503 Service Unavailable`` (``Retry-After: 5``, releasing in-flight lease)
    whenever any user hook raises.
    """

    def __init__(
        self,
        *,
        webhook_secret: str,
        previous_webhook_secret: str | None = None,
        environment: str | None = None,
        tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
        replay_store: Any | None = None,
        now_seconds: int | Callable[[], int] | None = None,
        get_invoice_state: Callable[[str, bool | None], PaymosInvoiceState | Mapping[str, Any] | None] | None = None,
        save_invoice_state: Callable[[PaymosInvoiceState, WebhookEvent, WebhookDispatchContext], None] | None = None,
        should_apply_deposit: Callable[[WebhookEvent, bool | None], tuple[bool, str]] | None = None,
        on_verified_event: Callable[[WebhookEvent, WebhookDispatchContext], None] | None = None,
        on_invoice_event: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
        on_invoice_paid: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
        on_invoice_paid_over: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
        on_invoice_settled: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
        on_invoice_paid_late: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
        on_invoice_expired: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
        on_invoice_cancelled: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
        on_invoice_underpaid: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
        on_payment_channel_deposit: Callable[[WebhookEvent, WebhookDispatchContext], None] | None = None,
        on_withdrawal_event: Callable[[WebhookEvent, WebhookDispatchContext], None] | None = None,
    ) -> None:
        if environment is not None and environment not in ("live", "sandbox", "test"):
            raise ValueError("environment must be 'live', 'sandbox', 'test', or None.")
        if (
            isinstance(max_body_bytes, bool)
            or not isinstance(max_body_bytes, int)
            or not (1 <= max_body_bytes <= DEFAULT_MAX_WEBHOOK_BODY_BYTES)
        ):
            raise ValueError(f"max_body_bytes must be between 1 and {DEFAULT_MAX_WEBHOOK_BODY_BYTES}.")
        self._webhook_secret = webhook_secret
        self._previous_webhook_secret = previous_webhook_secret
        self._environment = "sandbox" if environment == "test" else environment
        self._expected_is_test: bool | None = (
            True if self._environment == "sandbox" else (False if self._environment == "live" else None)
        )
        self._tolerance_seconds = tolerance_seconds
        self._max_body_bytes = max_body_bytes
        self._replay_store = replay_store if replay_store is not None else InMemoryWebhookReplayStore()
        self._now_seconds = now_seconds
        self._get_invoice_state = get_invoice_state
        self._save_invoice_state = save_invoice_state
        self._should_apply_deposit = should_apply_deposit
        self._on_verified_event = on_verified_event
        self._on_invoice_event = on_invoice_event
        self._on_invoice_paid = on_invoice_paid
        self._on_invoice_paid_over = on_invoice_paid_over
        self._on_invoice_settled = on_invoice_settled
        self._on_invoice_paid_late = on_invoice_paid_late
        self._on_invoice_expired = on_invoice_expired
        self._on_invoice_cancelled = on_invoice_cancelled
        self._on_invoice_underpaid = on_invoice_underpaid
        self._on_payment_channel_deposit = on_payment_channel_deposit
        self._on_withdrawal_event = on_withdrawal_event

    @property
    def max_body_bytes(self) -> int:
        return self._max_body_bytes

    @property
    def replay_store(self) -> Any:
        return self._replay_store

    def _resolve_now(self) -> int:
        if callable(self._now_seconds):
            return int(self._now_seconds())
        if isinstance(self._now_seconds, int) and not isinstance(self._now_seconds, bool):
            return self._now_seconds
        return int(time.time())

    def preflight(
        self,
        *,
        method: str,
        url: str | None = None,
        headers: Mapping[str, Any] | Sequence[tuple[str, str]] | None = None,
        instance: str | None = None,
    ) -> WebhookHttpResponse | None:
        return check_webhook_preflight(
            method=method,
            url=url,
            headers=headers,
            max_body_bytes=self._max_body_bytes,
            instance=instance,
        )

    def handle_request(
        self,
        *,
        method: str,
        headers: Mapping[str, Any] | Sequence[tuple[str, str]] | None,
        raw_body: bytes | bytearray | memoryview | str,
        url: str | None = None,
        instance: str | None = None,
        skip_preflight: bool = False,
    ) -> WebhookHttpResponse:
        if not skip_preflight:
            preflight_err = self.preflight(method=method, url=url, headers=headers, instance=instance)
            if preflight_err is not None:
                return preflight_err

        try:
            raw_bytes = _coerce_raw_bytes(raw_body)
        except PaymosWebhookError as exc:
            return _problem_response(exc.status, exc.code, exc.problem.detail, instance=instance)

        if len(raw_bytes) > self._max_body_bytes:
            return _problem_response(
                413,
                "payload_too_large",
                f"Webhook payload exceeds maximum allowed size ({self._max_body_bytes} bytes).",
                instance=instance,
                extra_headers={"Connection": "close"},
            )

        ok_pairs, pairs = _iter_header_pairs(headers)
        if not ok_pairs:
            return _problem_response(
                400,
                "invalid_header",
                "Webhook headers are malformed.",
                instance=instance,
                extra_headers={"Connection": "close"},
            )

        cl_vals = [v for k, v in pairs if k.lower() == "content-length"]
        if cl_vals:
            cl_ok, declared, cl_status, cl_code = _parse_content_length(cl_vals, self._max_body_bytes)
            if not cl_ok:
                return _problem_response(
                    cl_status,
                    cl_code,
                    "Invalid Content-Length header.",
                    instance=instance,
                    extra_headers={"Connection": "close"},
                )
            if declared is not None and declared != len(raw_bytes):
                return _problem_response(
                    400,
                    "content_length_mismatch",
                    "Webhook body length does not match declared Content-Length.",
                    instance=instance,
                    extra_headers={"Connection": "close"},
                )

        try:
            now_sec = self._resolve_now()
        except Exception:
            logger.error("Paymos webhook clock callback failed")
            return _problem_response(
                403,
                "invalid_signature",
                "Webhook signature verification failed.",
                instance=instance,
            )

        sig_lower = WEBHOOK_SIGNATURE_HEADER.lower()
        sig_vals = [v for k, v in pairs if k.lower() == sig_lower]
        sig_header = sig_vals[0] if sig_vals else None

        # Step 1 post-body: Constant-time dual-secret signature check (403) BEFORE replay store!
        try:
            parsed_sig = verify_webhook_signature(
                raw_bytes,
                sig_header,
                self._webhook_secret,
                previous_secret=self._previous_webhook_secret,
                tolerance_seconds=self._tolerance_seconds,
                now_seconds=now_sec,
                max_body_bytes=self._max_body_bytes,
            )
        except ValueError:
            logger.error("Paymos webhook verification configuration invalid")
            return _problem_response(
                403,
                "invalid_signature",
                "Webhook signature verification failed.",
                instance=instance,
            )
        except PaymosWebhookError as exc:
            return _problem_response(
                exc.status,
                exc.code,
                exc.problem.detail,
                instance=instance,
            )

        # Step 2: Strict RFC 8259 JSON & 18-event schema validation (400)
        try:
            parsed_json = strict_json_loads(raw_bytes, max_bytes=self._max_body_bytes)
            event = _validate_webhook_payload(parsed_json, parsed_sig.timestamp, raw_bytes)
        except PaymosWebhookError as exc:
            return _problem_response(exc.status, exc.code, exc.problem.detail, instance=instance)

        # Environment isolation check when dispatcher pins live vs sandbox
        if self._expected_is_test is not None and event.is_test is not None:
            if event.is_test != self._expected_is_test:
                return _problem_response(
                    400,
                    "environment_mismatch",
                    "Webhook payload environment does not match endpoint configuration.",
                    instance=instance,
                )

        eff_is_test = event.is_test if event.is_test is not None else self._expected_is_test
        eff_env = "sandbox" if eff_is_test is True else ("live" if eff_is_test is False else None)

        # Step 3: Optional monotonic 9-state invoice reconciliation & deposit finality check
        reconcile_result: ReconcileResult | None = None
        reconciled_invoice: PaymosInvoiceState | None = None
        deposit_applied = True
        deposit_reconcile_reason: str | None = None
        if event.event_type in _INVOICE_EVENT_SET:
            invoice_id = str(event.data.get("invoice_id"))
            existing_state: PaymosInvoiceState | Mapping[str, Any] | None = None
            if self._get_invoice_state is not None:
                try:
                    existing_state = self._get_invoice_state(invoice_id, eff_is_test)
                except Exception:
                    logger.error("Paymos webhook get_invoice_state raised an exception")
                    return _problem_response(
                        503,
                        "invoice_state_unavailable",
                        "Invoice state store is temporarily unavailable.",
                        instance=instance,
                        extra_headers={"Retry-After": "5"},
                    )
            try:
                reconcile_result = reconcile_invoice_webhook(existing_state, event)
                reconciled_invoice = reconcile_result.state
            except ValueError:
                return _problem_response(
                    400,
                    "invalid_invoice_state",
                    "Invoice webhook payload violates canonical invoice state invariants.",
                    instance=instance,
                )
        elif event.event_type in _DEPOSIT_EVENT_SET and self._should_apply_deposit is not None:
            try:
                deposit_applied, deposit_reconcile_reason = self._should_apply_deposit(event, eff_is_test)
            except Exception:
                logger.error("Paymos webhook deposit finality check raised an exception")
                return _problem_response(
                    503,
                    "deposit_state_unavailable",
                    "Deposit finality store is temporarily unavailable.",
                    instance=instance,
                    extra_headers={"Retry-After": "5"},
                )

        # Step 4: Two-stage replay protection (ONLY after 403 signature & 400 schema checks!)
        replay_key = format_replay_key(eff_is_test, event.event_id)
        try:
            begin_res = self._replay_store.begin(replay_key, now_seconds=now_sec)
        except Exception:
            logger.error("Paymos webhook replay store begin() failed")
            return _problem_response(
                503,
                "replay_store_unavailable",
                "Webhook deduplication store is temporarily unavailable.",
                instance=instance,
                extra_headers={"Retry-After": "5"},
            )

        if not begin_res.accepted:
            if begin_res.status == "saturated":
                return _problem_response(
                    503,
                    "replay_store_saturated",
                    "Webhook deduplication capacity is temporarily exhausted.",
                    instance=instance,
                    extra_headers={"Retry-After": "5"},
                )
            code = "webhook_in_flight" if begin_res.status == "in_flight" else "webhook_replay"
            detail = (
                "Webhook event is currently being processed."
                if begin_res.status == "in_flight"
                else "Webhook event has already been processed."
            )
            return _problem_response(409, code, detail, instance=instance)

        lease_token = begin_res.lease_token
        ctx = WebhookDispatchContext(
            replay_key=replay_key,
            payload_sha256=event.payload_sha256,
            matched_secret_slot=event.matched_secret_slot,
            timestamp=event.signature_timestamp,
            environment=eff_env,
            is_test=eff_is_test,
            reconciled_invoice=reconciled_invoice,
            reconcile_result=reconcile_result,
        )

        should_dispatch = (reconcile_result is None or reconcile_result.applied) and deposit_applied

        # Step 5: Dispatch hooks (suppressed whenever not reconcile_result.applied or deposit already confirmed).
        # save_invoice_state runs AFTER all callbacks succeed so a throwing callback on attempt #1 (503)
        # never prematurely persists reconciled state before retry #2 executes callbacks.
        try:
            if should_dispatch:
                if self._on_verified_event is not None:
                    self._on_verified_event(event, ctx)
                if reconciled_invoice is not None:
                    if self._on_invoice_event is not None:
                        self._on_invoice_event(event, reconciled_invoice, ctx)
                    if event.event_type == "invoice.paid":
                        if self._on_invoice_paid is not None:
                            self._on_invoice_paid(event, reconciled_invoice, ctx)
                        if self._on_invoice_settled is not None:
                            self._on_invoice_settled(event, reconciled_invoice, ctx)
                    elif event.event_type == "invoice.paid_over":
                        if self._on_invoice_paid_over is not None:
                            self._on_invoice_paid_over(event, reconciled_invoice, ctx)
                        if self._on_invoice_settled is not None:
                            self._on_invoice_settled(event, reconciled_invoice, ctx)
                    elif event.event_type == "invoice.paid_late" and self._on_invoice_paid_late is not None:
                        self._on_invoice_paid_late(event, reconciled_invoice, ctx)
                    elif event.event_type == "invoice.expired" and self._on_invoice_expired is not None:
                        self._on_invoice_expired(event, reconciled_invoice, ctx)
                    elif event.event_type == "invoice.cancelled" and self._on_invoice_cancelled is not None:
                        self._on_invoice_cancelled(event, reconciled_invoice, ctx)
                    elif event.event_type == "invoice.underpaid" and self._on_invoice_underpaid is not None:
                        self._on_invoice_underpaid(event, reconciled_invoice, ctx)
                elif event.event_type in _DEPOSIT_EVENT_SET and self._on_payment_channel_deposit is not None:
                    self._on_payment_channel_deposit(event, ctx)
                elif event.event_type in _WITHDRAWAL_EVENT_SET and self._on_withdrawal_event is not None:
                    self._on_withdrawal_event(event, ctx)
                if reconciled_invoice is not None and self._save_invoice_state is not None:
                    self._save_invoice_state(reconciled_invoice, event, ctx)
            ctx.commit()
        except Exception as exc:
            logger.error(
                "Paymos webhook hook raised %s for event_type=%s",
                type(exc).__name__,
                event.event_type,
            )
            try:
                if ctx.committed:
                    self._replay_store.complete(replay_key, lease_token, now_seconds=now_sec)
                else:
                    self._replay_store.release(replay_key, lease_token)
            except Exception:
                pass
            return _problem_response(
                503,
                "webhook_handler_unavailable",
                "Webhook event processing is temporarily unavailable.",
                instance=instance,
                extra_headers={"Retry-After": "5"},
            )

        try:
            completed_ok = bool(self._replay_store.complete(replay_key, lease_token, now_seconds=now_sec))
        except Exception:
            completed_ok = False

        if not completed_ok:
            return _problem_response(
                503,
                "replay_store_unavailable",
                "Webhook deduplication store failed to record completion.",
                instance=instance,
                extra_headers={"Retry-After": "5"},
            )

        resp_payload: dict[str, Any] = {
            "received": True,
            "event_id": event.event_id,
            "event_type": event.event_type,
            "applied": should_dispatch,
        }
        if reconcile_result is not None:
            resp_payload["reconcile_reason"] = reconcile_result.reason
        elif deposit_reconcile_reason is not None:
            resp_payload["reconcile_reason"] = deposit_reconcile_reason
        return _json_ok_response(resp_payload)
