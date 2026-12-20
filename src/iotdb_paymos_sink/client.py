"""Zero-dependency SSRF-hardened Python stdlib HTTPS client for Paymos Merchant API v1.

Full Payment (``pk_*``) + optional Payout (``rk_*``) role-separated endpoint coverage
across ``/v1/time``, ``/v1/balances``, ``/v1/invoices``, ``/v1/payment-channels``,
``/v1/payment-channel-deposits``, ``/v1/withdrawals``, ``/v1/refunds``, and sandbox
simulators, backed by ``ssrf.py`` DNS pinning, TLS 1.2+, zero redirects, ignored
environment proxies, Slowloris deadline sockets, and ``<= 1 MiB`` bounded reads.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import ssl
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .catalog import (
    API_BASE_URL,
    DEFAULT_MAX_PAGES,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIMEOUT_SECONDS,
    INVOICE_LIST_ALLOWED_PARAMS,
    INVOICE_STATUSES,
    LATE_PAYMENT_ALLOWED_STATUSES,
    MAX_LIST_UNIX_TIMESTAMP,
    MAX_UNIX_TIMESTAMP,
    PAYMENT_CHANNEL_DEPOSIT_LIST_ALLOWED_PARAMS,
    PAYMENT_CHANNEL_DEPOSIT_STATUSES,
    PAYMENT_CHANNEL_LIST_ALLOWED_PARAMS,
    PAYMENT_CHANNEL_STATUSES,
    REFUND_LIST_ALLOWED_PARAMS,
    REFUND_MODES,
    USER_AGENT,
    WITHDRAWAL_LIST_ALLOWED_PARAMS,
    WITHDRAWAL_STATUSES,
    encode_path_segment,
    is_asset_compatible_with_network,
    is_crypto_currency,
    is_deposit_network,
    is_fiat_currency,
    is_network_chain_id_compatible,
    is_payment_channel_network,
    is_supported_currency,
    is_terminal_invoice_status,
    is_valid_chain_id,
    is_valid_decimal_amount,
    is_valid_non_negative_decimal_amount,
    is_valid_tron_address,
    is_withdrawal_network,
    parse_rfc3339_utc_ns,
    validate_api_base_url,
    validate_api_path,
    validate_checkout_url,
    validate_decimal_amount,
    validate_invoice_id,
    validate_payment_channel_deposit_id,
    validate_payment_channel_id,
    validate_project_id,
    validate_refund_id,
    validate_withdrawal_id,
)
from .problem import (
    PaymosAuthError,
    PaymosError,
    PaymosNetworkError,
    PaymosRateLimitError,
    PaymosValidationError,
    build_problem_details,
    parse_problem_details,
    raise_for_problem,
)
from .redactor import (
    KeyEnvironment,
    KeyRole,
    contains_control_char,
    contains_lone_surrogate,
    contains_non_widget_secret_prefix,
    is_clean_allowing_widget_token,
    redact_secrets,
    validate_credential_pair,
)
from .signer import (
    canonicalize_query,
    parse_retry_after_seconds,
    required_role_for_route,
    sign_request,
    utf16_len,
)
from .ssrf import (
    PinnedHTTPConnection,
    PinnedHTTPSConnection,
    build_default_ssl_context,
    read_bounded_response,
)
from .webhook import strict_json_loads

__all__ = (
    "DEFAULT_BASE_DELAY_SECONDS",
    "DEFAULT_MAX_RETRIES",
    "MAX_ALLOWED_PAGES",
    "MAX_PRODUCT_QUANTITY",
    "MAX_RETRY_DELAY_SECONDS",
    "MAX_SERVER_TIME_SECONDS",
    "MIN_SERVER_TIME_SECONDS",
    "DepositFeedBatch",
    "PaymosClient",
    "validate_balances_response",
)

DEFAULT_MAX_RETRIES = 2
DEFAULT_BASE_DELAY_SECONDS = 0.150
MAX_RETRY_DELAY_SECONDS = 30.0
MAX_ALLOWED_PAGES = 1000
MAX_PRODUCT_QUANTITY = 2_147_483_647

MIN_SERVER_TIME_SECONDS = 1_577_836_800  # 2020-01-01T00:00:00Z
MAX_SERVER_TIME_SECONDS = 4_102_444_800  # 2100-01-01T00:00:00Z

_INVOICE_STATUS_SET = frozenset(INVOICE_STATUSES)
_WITHDRAWAL_STATUS_SET = frozenset(WITHDRAWAL_STATUSES)
_TERMINAL_WITHDRAWAL_STATUS_SET = frozenset({"completed", "failed", "cancelled"})
_PAYMENT_CHANNEL_STATUS_SET = frozenset(PAYMENT_CHANNEL_STATUSES)
_PAYMENT_CHANNEL_DEPOSIT_STATUS_SET = frozenset(PAYMENT_CHANNEL_DEPOSIT_STATUSES)
_REFUND_MODE_SET = frozenset(REFUND_MODES)
_DEPOSIT_MONETARY_FIELDS = ("amount", "gross", "fee", "net")
_REFUND_SIMULATE_STATUSES = frozenset({"completed", "failed", "cancelled"})
_SANDBOX_INVOICE_STAGES = frozenset({"paid", "overpaid", "underpay", "cancel"})
_SANDBOX_DEPOSIT_STAGES = frozenset({"confirming", "reorged", "confirmed"})
_PRODUCT_UNIT_AMOUNT_RE = re.compile(r"^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\Z", re.ASCII)
_BIDI_CONTROL_CODES: frozenset[int] = frozenset(
    {
        0x061C,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    }
)


def _contains_bidi_char(value: str) -> bool:
    for ch in value:
        if ord(ch) in _BIDI_CONTROL_CODES:
            return True
    return False


def _has_disallowed_description_char(value: str) -> bool:
    """Reject NUL, ESC, bare CR, C0 (other than LF/CRLF), C1/DEL, LS/PS, Bidi, and lone surrogates."""
    n = len(value)
    for idx, ch in enumerate(value):
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
        if code in _BIDI_CONTROL_CODES or code == 0x2028 or code == 0x2029:
            return True
        if 0x7F <= code <= 0x9F:
            return True
        if code <= 0x1F:
            if code == 0x0A:  # \n
                continue
            if code == 0x0D:  # \r allowed ONLY as part of \r\n
                if idx + 1 < n and value[idx + 1] == "\n":
                    continue
                return True
            return True
    return False


def _validate_onchain_crypto_amount(
    amount: object,
    currency: str,
    *,
    allow_zero: bool = False,
) -> str:
    """Validate an on-chain crypto amount (canonical decimal string up to 18dp; never float)."""
    if not is_crypto_currency(currency):
        raise ValueError("Currency must be a supported Paymos crypto asset.")
    ok = is_valid_non_negative_decimal_amount(amount) if allow_zero else is_valid_decimal_amount(amount)
    if not ok:
        raise ValueError("On-chain crypto amount must be a canonical decimal string (up to 18dp).")
    assert isinstance(amount, str)
    return amount

_DEFAULT_SSL_CONTEXT = build_default_ssl_context()


@dataclass(frozen=True)
class DepositFeedBatch:
    """Monotonic batch returned from ``GET /v1/payment-channel-deposits``."""

    items: tuple[dict[str, Any], ...]
    next_cursor: str
    blocked: dict[str, Any] | None
    pages_fetched: int


@dataclass(frozen=True)
class _WireResponse:
    status: int
    body: bytes
    headers: Mapping[str, str]


def _network_error(code: str, detail: str, status: int = 502) -> PaymosNetworkError:
    return PaymosNetworkError(build_problem_details(status, code=code, detail=detail))


def _validation_error(code: str, detail: str) -> PaymosValidationError:
    return PaymosValidationError(build_problem_details(400, code=code, detail=detail))


def _auth_error(code: str, detail: str, status: int = 403) -> PaymosAuthError:
    return PaymosAuthError(build_problem_details(status, code=code, detail=detail))


def validate_balances_response(payload: Any, *, is_test: bool = False) -> list[dict[str, Any]]:
    """Validate ``GET /v1/balances`` top-level JSON array response."""
    if not isinstance(is_test, bool):
        raise _validation_error("invalid_config", "is_test must be a strict bool.")
    if not isinstance(payload, list):
        raise _validation_error(
            "invalid_balances_response",
            "GET /v1/balances must return a top-level JSON array.",
        )
    out: list[dict[str, Any]] = []
    for item in payload:
        if not isinstance(item, Mapping):
            raise _validation_error("invalid_balances_response", "Balance entry must be a JSON object.")
        curr = item.get("currency")
        if not isinstance(curr, str) or not is_crypto_currency(curr):
            raise _validation_error(
                "invalid_balances_response",
                "Balance entry must use a supported crypto currency.",
            )
        avail = item.get("available")
        if not isinstance(avail, str) or not is_valid_non_negative_decimal_amount(avail):
            raise _validation_error(
                "invalid_balances_response",
                "Balance entry requires a canonical non-negative decimal string 'available'.",
            )
        for amt_field in ("pending", "locked", "balance", "total"):
            if amt_field in item and item[amt_field] is not None:
                if not isinstance(item[amt_field], str) or not is_valid_non_negative_decimal_amount(
                    item[amt_field]
                ):
                    raise _validation_error(
                        "invalid_balances_response",
                        f"Balance field '{amt_field}' must be a canonical decimal string.",
                    )
        b_net = item.get("network")
        if b_net is not None:
            if not isinstance(b_net, str) or not is_deposit_network(b_net):
                raise _validation_error("invalid_network", "Balance entry has unsupported Paymos network.")
            if not is_asset_compatible_with_network(curr, b_net, for_withdrawal=False):
                raise _validation_error(
                    "incompatible_asset_network",
                    "Balance currency is incompatible with balance network.",
                )
        b_cid = item.get("chain_id")
        if b_cid is not None:
            if not is_valid_chain_id(b_cid, is_test=is_test):
                raise _validation_error(
                    "invalid_chain_id",
                    "Balance chain_id is invalid for the client environment.",
                )
            if isinstance(b_net, str) and not is_network_chain_id_compatible(
                b_net, b_cid, is_test=is_test
            ):
                raise _validation_error(
                    "incompatible_network_chain_id",
                    "Balance chain_id does not match balance network.",
                )
        out.append(dict(item))
    return out


def _validate_external_id_value(
    value: object,
    *,
    field_name: str,
    max_len: int = 128,
    disallow_lowercase_widget_prefix: bool = False,
) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise _validation_error("invalid_field", f"{field_name} must be a non-empty string (<= {max_len} chars).")
    if contains_control_char(value) or contains_lone_surrogate(value):
        raise _validation_error("invalid_field", f"{field_name} contains disallowed characters.")
    trimmed = value.strip()
    if not trimmed or len(trimmed) > max_len:
        raise _validation_error("invalid_field", f"{field_name} must be non-empty (<= {max_len} chars).")
    if disallow_lowercase_widget_prefix and trimmed.startswith("wgt_"):
        raise _validation_error(
            "reserved_prefix",
            f"{field_name} must not start with reserved lowercase prefix 'wgt_'.",
        )
    if contains_non_widget_secret_prefix(trimmed) or not is_clean_allowing_widget_token(trimmed):
        raise _validation_error("secret_in_field", f"{field_name} must not contain credentials or secrets.")
    return trimmed


def _validate_client_id_value(value: object, *, max_len: int = 200) -> str:
    """Validate ``client_id`` (<= 200 Unicode scalars; NO ``wgt_`` prefix ban; non-whitespace)."""
    if not isinstance(value, str) or not value or not value.strip() or len(value) > max_len:
        raise _validation_error("invalid_field", f"client_id must be a non-empty string (<= {max_len} chars).")
    if contains_control_char(value) or contains_lone_surrogate(value):
        raise _validation_error("invalid_field", "client_id contains disallowed characters.")
    if contains_non_widget_secret_prefix(value) or not is_clean_allowing_widget_token(value):
        raise _validation_error("secret_in_field", "client_id must not contain credentials or secrets.")
    return value


def _validate_status_filter(
    status: object,
    allowed_set: frozenset[str],
    label: str,
) -> list[str]:
    if isinstance(status, str):
        statuses = [status]
    elif isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)):
        statuses = list(status)
    else:
        raise _validation_error("invalid_status", f"Unsupported {label} status filter.")
    if not statuses:
        raise _validation_error("invalid_status", f"{label} status filter must not be empty.")
    seen: set[str] = set()
    for st in statuses:
        if not isinstance(st, str) or st not in allowed_set:
            raise _validation_error("invalid_status", f"Unsupported {label} status filter.")
        if st in seen:
            raise _validation_error("duplicate_status", f"Duplicate {label} status filter value.")
        seen.add(st)
    return statuses


def _merge_extra_params(
    explicit: dict[str, Any],
    extra_params: Mapping[str, Any] | None,
    allowed_set: frozenset[str],
    endpoint: str,
) -> dict[str, Any]:
    if not extra_params:
        return explicit
    bad = set(extra_params.keys()) - allowed_set
    if bad:
        raise _validation_error("unknown_query_param", f"Unsupported query parameter for {endpoint}.")
    merged = dict(explicit)
    for k, v in extra_params.items():
        if v is None:
            continue
        if merged.get(k) is not None:
            raise _validation_error(
                "duplicate_query_param",
                f"Query parameter '{k}' cannot be passed in both explicit arguments and extra_params.",
            )
        merged[k] = v
    return merged


def _validate_cancel_reason(reason: object) -> str:
    if not isinstance(reason, str):
        raise _validation_error("invalid_reason", "Cancellation reason is required and must be a string.")
    if contains_control_char(reason) or contains_lone_surrogate(reason):
        raise _validation_error("invalid_reason", "Cancellation reason contains disallowed control characters.")
    trimmed = reason.strip()
    u16_len = utf16_len(trimmed)
    if not (1 <= u16_len <= 500):
        raise _validation_error(
            "invalid_reason",
            "Cancellation reason must be 1 to 500 UTF-16 code units.",
        )
    if redact_secrets(trimmed) != trimmed:
        raise _validation_error("invalid_reason", "Cancellation reason must not contain secrets.")
    return trimmed


def _validate_limit(limit: object) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
        raise _validation_error("invalid_limit", "limit must be a strict integer between 1 and 100.")
    return limit


def _validate_cursor(cursor: object) -> str:
    if not isinstance(cursor, str) or not cursor or len(cursor) > 512:
        raise _validation_error("invalid_cursor", "cursor must be a non-empty string up to 512 chars.")
    if contains_control_char(cursor) or contains_lone_surrogate(cursor) or any(ch.isspace() for ch in cursor):
        raise _validation_error("invalid_cursor", "cursor contains disallowed characters.")
    if redact_secrets(cursor) != cursor:
        raise _validation_error("invalid_cursor", "cursor must not contain credentials or secrets.")
    return cursor


def _validate_list_unix_ts(value: object, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= MAX_LIST_UNIX_TIMESTAMP):
        raise _validation_error("invalid_timestamp", f"{field_name} must be a Unix epoch integer.")
    return value


def _validate_products(products: object, currency: str) -> list[dict[str, Any]]:
    if not isinstance(products, Sequence) or isinstance(products, (str, bytes, bytearray)):
        raise _validation_error("invalid_products", "products must be a list of product objects.")
    if not (1 <= len(products) <= 50):
        raise _validation_error("invalid_products", "products must contain between 1 and 50 items.")
    allowed_item_keys = frozenset({"title", "description", "quantity", "unit_amount"})
    cleaned: list[dict[str, Any]] = []
    for item in products:
        if not isinstance(item, Mapping):
            raise _validation_error("invalid_products", "Each product item must be an object.")
        extra = set(item.keys()) - allowed_item_keys
        if extra:
            raise _validation_error("invalid_products", "Product item contains unsupported fields.")
        title = item.get("title")
        if (
            not isinstance(title, str)
            or contains_control_char(title)
            or contains_lone_surrogate(title)
            or _contains_bidi_char(title)
        ):
            raise _validation_error(
                "invalid_products",
                "Product title must be a string without disallowed control or bidi characters.",
            )
        trimmed_title = title.strip()
        if not (1 <= len(trimmed_title) <= 200):
            raise _validation_error(
                "invalid_products",
                "Product title must be 1 to 200 trimmed Unicode scalar characters.",
            )
        qty = item.get("quantity")
        if isinstance(qty, bool) or not isinstance(qty, int) or not (1 <= qty <= MAX_PRODUCT_QUANTITY):
            raise _validation_error(
                "invalid_products",
                f"Product quantity must be an integer between 1 and {MAX_PRODUCT_QUANTITY}.",
            )
        unit_amount = item.get("unit_amount")
        if not is_supported_currency(currency):
            raise _validation_error("invalid_currency", "Unsupported Paymos currency.")
        # Product unit_amount allows "0"/"0.00" up to 18dp / 20 int digits WITHOUT currency minor-unit cap.
        if not isinstance(unit_amount, str) or not _PRODUCT_UNIT_AMOUNT_RE.fullmatch(unit_amount):
            raise _validation_error("invalid_products", "Product unit_amount must be a canonical decimal string.")

        entry: dict[str, Any] = {
            "title": trimmed_title,
            "quantity": qty,
            "unit_amount": unit_amount,
        }
        desc = item.get("description")
        if desc is not None:
            if not isinstance(desc, str) or _has_disallowed_description_char(desc):
                raise _validation_error(
                    "invalid_products",
                    "Product description must be a string without disallowed control or bidi characters.",
                )
            trimmed_desc = desc.strip()
            if trimmed_desc:
                if len(trimmed_desc) > 2000:
                    raise _validation_error(
                        "invalid_products",
                        "Product description must be <= 2000 trimmed Unicode scalar characters.",
                    )
                entry["description"] = trimmed_desc
        cleaned.append(entry)
    return cleaned


class PaymosClient:
    """Zero-dependency SSRF-hardened Paymos Merchant API v1 client.

    Supports both single-key usage (Payment ``pk_*`` OR Payout ``rk_*``) and dual-key usage
    (Payment ``pk_*`` primary + Payout ``rk_*`` secondary in the same environment).
    """

    def __init__(
        self,
        api_key: str,
        api_secret: str,
        *,
        payout_api_key: str | None = None,
        payout_api_secret: str | None = None,
        base_url: str = API_BASE_URL,
        allow_loopback_http: bool = False,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay: float = DEFAULT_BASE_DELAY_SECONDS,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        ssl_context: ssl.SSLContext | None = None,
        clock: Callable[[], float] | None = None,
        monotonic: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        try:
            primary_meta = validate_credential_pair(api_key, api_secret)
            clean_origin = validate_api_base_url(base_url, allow_loopback_http=allow_loopback_http)
        except ValueError as exc:
            raise _validation_error("invalid_config", "Invalid PaymosClient configuration.") from exc

        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not (0.05 <= float(timeout) <= 300.0):
            raise _validation_error("invalid_config", "timeout must be between 0.05 and 300 seconds.")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or not (0 <= max_retries <= 5):
            raise _validation_error("invalid_config", "max_retries must be an integer between 0 and 5.")
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or not (1024 <= max_response_bytes <= 10_485_760)
        ):
            raise _validation_error("invalid_config", "max_response_bytes out of safe bounds.")

        self._payment_creds: tuple[str, str] | None = None
        self._payout_creds: tuple[str, str] | None = None
        self._environment: KeyEnvironment = primary_meta.environment

        if primary_meta.role == KeyRole.PAYMENT:
            self._payment_creds = (api_key, api_secret)
        else:
            self._payout_creds = (api_key, api_secret)

        if payout_api_key is not None or payout_api_secret is not None:
            if payout_api_key is None or payout_api_secret is None:
                raise _validation_error(
                    "invalid_config",
                    "Both payout_api_key and payout_api_secret must be provided together.",
                )
            try:
                payout_meta = validate_credential_pair(payout_api_key, payout_api_secret)
            except ValueError as exc:
                raise _validation_error("invalid_config", "Invalid payout credential pair.") from exc
            if payout_meta.role != KeyRole.PAYOUT:
                raise _validation_error("invalid_config", "payout_api_key must use an rk_* prefix.")
            if payout_meta.environment != self._environment:
                raise _validation_error(
                    "invalid_config",
                    "Primary and payout keys must belong to the same Paymos environment.",
                )
            self._payout_creds = (payout_api_key, payout_api_secret)

        self._base_url = clean_origin
        parsed = urlsplit(clean_origin)
        self._scheme = parsed.scheme
        self._host = parsed.hostname or ""
        self._port = parsed.port or (443 if self._scheme == "https" else 80)
        self._is_loopback = allow_loopback_http and (self._host in ("127.0.0.1", "localhost", "::1"))
        self._timeout = float(timeout)
        self._max_retries = max_retries
        self._base_delay = float(base_delay)
        self._max_response_bytes = max_response_bytes
        self._ssl_context = ssl_context or _DEFAULT_SSL_CONTEXT
        self._clock = clock or time.time
        self._monotonic = monotonic or time.monotonic
        self._sleep = sleep or time.sleep

    @property
    def base_url(self) -> str:
        return self._base_url

    @property
    def environment(self) -> KeyEnvironment:
        return self._environment

    @property
    def is_sandbox(self) -> bool:
        return self._environment == KeyEnvironment.SANDBOX

    def _secrets_tuple(self) -> tuple[str, ...]:
        items: list[str] = []
        if self._payment_creds is not None:
            items.extend(self._payment_creds)
        if self._payout_creds is not None:
            items.extend(self._payout_creds)
        return tuple(items)

    def _select_credentials(self, method: str, path: str) -> tuple[str, str] | None:
        try:
            role, sandbox_only = required_role_for_route(method, path)
        except ValueError as exc:
            raise _validation_error("unsupported_route", "Unsupported Paymos Merchant API route.") from exc
        if role is None:
            return None
        if sandbox_only and self._environment != KeyEnvironment.SANDBOX:
            raise _auth_error(
                "sandbox_only_route",
                "Sandbox simulator endpoints require *_test_* sandbox credentials.",
                status=403,
            )
        creds = self._payment_creds if role == KeyRole.PAYMENT else self._payout_creds
        if creds is None:
            needed = "pk_*" if role == KeyRole.PAYMENT else "rk_*"
            raise _auth_error(
                "wrong_key_role",
                f"Endpoint {method.upper()} {path} requires a {role.value} API key ({needed}).",
                status=403,
            )
        return creds

    def _request_once(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, object] | Sequence[tuple[str, object]] | None = None,
        body_bytes: bytes = b"",
    ) -> _WireResponse:
        creds = self._select_credentials(method, path)
        try:
            canon_query = canonicalize_query(query)
        except (ValueError, TypeError) as exc:
            raise _validation_error("invalid_query", "Invalid request query parameters.") from exc
        target = f"{path}?{canon_query}" if canon_query else path

        headers: dict[str, str] = {
            "Accept": "application/json",
            "Accept-Encoding": "gzip, deflate",
            "User-Agent": USER_AGENT,
            "Connection": "close",
        }
        if body_bytes:
            headers["Content-Type"] = "application/json; charset=utf-8"

        if creds is not None:
            ts = int(self._clock())
            signed = sign_request(
                creds[0],
                creds[1],
                method,
                path,
                query=canon_query,
                body=body_bytes,
                timestamp=ts,
                enforce_route_role=True,
            )
            headers.update(signed.as_header_dict())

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
            conn.request(method.upper(), target, body=body_bytes if body_bytes else None, headers=headers)
            resp = conn.getresponse()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            if 300 <= resp.status <= 399:
                raise _network_error(
                    "redirect_refused",
                    f"Paymos API client refused HTTP {resp.status} redirect.",
                    status=502,
                )
            raw_body = read_bounded_response(
                resp,
                max_bytes=self._max_response_bytes,
                overall_deadline=deadline,
                monotonic=self._monotonic,
            )
            return _WireResponse(status=resp.status, body=raw_body, headers=resp_headers)
        except PaymosError:
            raise
        except socket.timeout as exc:
            raise _network_error("request_timeout", "Paymos API request timed out.", status=408) from exc
        except (http.client.HTTPException, OSError) as exc:
            raise _network_error("transport_error", "Paymos API transport request failed.") from exc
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

    def request_json(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, object] | Sequence[tuple[str, object]] | None = None,
        json_body: Mapping[str, Any] | None = None,
    ) -> Any:
        """Execute a signed Merchant API request with bounded retries and strict JSON parsing."""
        upper = method.upper()
        validate_api_path(path)
        body_bytes = (
            json.dumps(json_body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if json_body is not None
            else b""
        )
        can_retry_transport_or_5xx = upper in ("GET", "HEAD", "OPTIONS")
        can_retry_429 = upper in ("GET", "HEAD", "OPTIONS", "POST")
        secrets_tuple = self._secrets_tuple()

        attempt = 0
        while True:
            try:
                wire = self._request_once(upper, path, query=query, body_bytes=body_bytes)
            except PaymosNetworkError:
                if can_retry_transport_or_5xx and attempt < self._max_retries:
                    attempt += 1
                    self._sleep(min(self._base_delay * (2 ** (attempt - 1)), MAX_RETRY_DELAY_SECONDS))
                    continue
                raise

            if 200 <= wire.status <= 299:
                if wire.status == 204 or not wire.body:
                    return {}
                try:
                    return strict_json_loads(wire.body, max_bytes=self._max_response_bytes)
                except PaymosError as exc:
                    raise _network_error(
                        "invalid_json_response",
                        "Paymos API returned malformed JSON response.",
                        status=502,
                    ) from exc

            retry_after = parse_retry_after_seconds(wire.headers.get("retry-after"), now=self._clock())
            if wire.status == 429 and can_retry_429 and attempt < self._max_retries:
                attempt += 1
                delay = (
                    float(retry_after)
                    if retry_after is not None
                    else (self._base_delay * (2 ** (attempt - 1)))
                )
                self._sleep(min(delay, MAX_RETRY_DELAY_SECONDS))
                continue
            if 500 <= wire.status <= 599 and can_retry_transport_or_5xx and attempt < self._max_retries:
                attempt += 1
                self._sleep(min(self._base_delay * (2 ** (attempt - 1)), MAX_RETRY_DELAY_SECONDS))
                continue

            problem = parse_problem_details(
                wire.status,
                wire.body,
                request_id=wire.headers.get("x-request-id"),
                retry_after=retry_after,
                secrets=secrets_tuple,
            )
            if wire.status == 429:
                raise PaymosRateLimitError(problem)
            raise_for_problem(problem)

    # ------------------------------------------------------------------
    # System & Balances
    # ------------------------------------------------------------------

    def get_time(self) -> int:
        """Fetch unsigned server Unix timestamp from ``GET /v1/time``."""
        data = self.request_json("GET", "/v1/time")
        if not isinstance(data, Mapping):
            raise _validation_error("invalid_time", "GET /v1/time must return a JSON object.")
        ts = data.get("server_time")
        if (
            isinstance(ts, bool)
            or not isinstance(ts, int)
            or not (MIN_SERVER_TIME_SECONDS <= ts <= MAX_SERVER_TIME_SECONDS)
        ):
            raise _validation_error("invalid_time", "server_time is outside valid Unix timestamp bounds.")
        return ts

    get_server_time = get_time

    def get_balances(self) -> list[dict[str, Any]]:
        """Fetch merchant balances via ``GET /v1/balances`` (Payout ``rk_*`` key ONLY)."""
        data = self.request_json("GET", "/v1/balances")
        return validate_balances_response(data, is_test=self.is_sandbox)

    # ------------------------------------------------------------------
    # Invoices (Payment pk_* key ONLY)
    # ------------------------------------------------------------------

    def _validate_invoice_response(self, data: Any) -> dict[str, Any]:
        if not isinstance(data, Mapping):
            raise _validation_error("invalid_invoice_response", "Invoice response must be a JSON object.")
        try:
            inv_id = validate_invoice_id(data.get("invoice_id"))
        except ValueError as exc:
            raise _validation_error("invalid_invoice_response", "Response has invalid invoice_id.") from exc
        inv_status = data.get("status")
        if inv_status is not None and (not isinstance(inv_status, str) or inv_status not in _INVOICE_STATUS_SET):
            raise _validation_error("invalid_invoice_response", "Response has unsupported invoice status.")
        raw_is_final = data.get("is_final")
        if raw_is_final is not None:
            if not isinstance(raw_is_final, bool):
                raise _validation_error("invalid_invoice_response", "Response is_final must be a strict bool.")
            if isinstance(inv_status, str) and raw_is_final != is_terminal_invoice_status(inv_status):
                raise _validation_error(
                    "invalid_invoice_response",
                    "Response is_final contradicts invoice status.",
                )
        for url_field in ("payment_url", "hosted_checkout_url"):
            if data.get(url_field) is not None:
                try:
                    validate_checkout_url(data[url_field], expected_invoice_id=inv_id)
                except ValueError as exc:
                    raise _validation_error(
                        "invalid_payment_url",
                        f"Response {url_field} failed Paymos Hosted Checkout allowlist validation.",
                    ) from exc
        raw_is_test = data.get("is_test")
        if raw_is_test is not None:
            if not isinstance(raw_is_test, bool):
                raise _validation_error("invalid_invoice_response", "Response is_test must be a strict bool.")
            if raw_is_test != self.is_sandbox:
                raise _validation_error("environment_mismatch", "Response is_test does not match client environment.")
        order = data.get("order")
        if order is not None:
            if not isinstance(order, Mapping):
                raise _validation_error("invalid_invoice_response", "Response order must be a JSON object.")
            o_curr = order.get("currency")
            o_amt = order.get("amount")
            if (o_amt is None) != (o_curr is None):
                raise _validation_error(
                    "invalid_invoice_response",
                    "Response order requires both amount and currency atomically.",
                )
            if o_amt is not None and o_curr is not None:
                if not isinstance(o_curr, str) or not is_supported_currency(o_curr):
                    raise _validation_error("invalid_invoice_response", "Response order.currency is unsupported.")
                try:
                    validate_decimal_amount(o_amt, o_curr, allow_zero=True)
                except ValueError as exc:
                    raise _validation_error(
                        "invalid_invoice_response",
                        "Response order.amount is invalid for order.currency.",
                    ) from exc
        top_cid = data.get("chain_id")
        if top_cid is not None and not is_valid_chain_id(top_cid, is_test=self.is_sandbox):
            raise _validation_error("invalid_chain_id", "Response chain_id is invalid for client environment.")
        payment = data.get("payment")
        if payment is not None:
            if not isinstance(payment, Mapping):
                raise _validation_error("invalid_invoice_response", "Response payment must be a JSON object.")
            p_curr = payment.get("currency")
            p_net = payment.get("network")
            if p_curr is not None and (not isinstance(p_curr, str) or not is_crypto_currency(p_curr)):
                raise _validation_error("invalid_invoice_response", "Response payment.currency must be crypto.")
            if p_net is not None and (not isinstance(p_net, str) or not is_deposit_network(p_net)):
                raise _validation_error("invalid_network", "Response payment.network is unsupported.")
            p_exp = payment.get("expected")
            p_paid = payment.get("paid")
            p_recv = payment.get("received")
            if p_exp is not None or p_paid is not None or p_recv is not None:
                if not isinstance(p_curr, str) or not is_crypto_currency(p_curr):
                    raise _validation_error(
                        "invalid_invoice_response",
                        "Response payment amounts require a valid crypto payment.currency.",
                    )
                for amt_k, amt_v in (("expected", p_exp), ("paid", p_paid), ("received", p_recv)):
                    if amt_v is not None and not is_valid_non_negative_decimal_amount(amt_v):
                        raise _validation_error(
                            "invalid_invoice_response",
                            f"Response payment.{amt_k} must be a canonical non-negative decimal string.",
                        )
                if p_paid is not None and p_recv is not None and p_paid != p_recv:
                    raise _validation_error(
                        "conflicting_payment_amounts",
                        "Conflicting response payment.paid and payment.received amounts.",
                    )
            if (
                isinstance(p_curr, str)
                and isinstance(p_net, str)
                and not is_asset_compatible_with_network(p_curr, p_net, for_withdrawal=False)
            ):
                raise _validation_error(
                    "incompatible_asset_network",
                    "Response payment.currency is incompatible with payment.network.",
                )
            p_cid = payment.get("chain_id")
            if p_cid is not None and not is_valid_chain_id(p_cid, is_test=self.is_sandbox):
                raise _validation_error("invalid_chain_id", "Response payment.chain_id is invalid for environment.")
            if p_cid is not None and top_cid is not None and p_cid != top_cid:
                raise _validation_error(
                    "conflicting_chain_id",
                    "Conflicting chain_id between invoice and payment.",
                )
            eff_cid = p_cid if p_cid is not None else top_cid
            if isinstance(p_net, str) and eff_cid is not None and not is_network_chain_id_compatible(
                p_net, eff_cid, is_test=self.is_sandbox
            ):
                raise _validation_error(
                    "incompatible_network_chain_id",
                    "Response chain_id does not match payment network.",
                )

        raw_paid_late = data.get("paid_late")
        if raw_paid_late is not None and not isinstance(raw_paid_late, bool):
            raise _validation_error("invalid_invoice_response", "Response paid_late must be a strict bool.")
        raw_paid_late_at = data.get("paid_late_at")
        if raw_paid_late_at is None and isinstance(payment, Mapping):
            raw_paid_late_at = payment.get("paid_late_at")
        if raw_paid_late_at is not None:
            if (
                isinstance(raw_paid_late_at, bool)
                or not isinstance(raw_paid_late_at, int)
                or not (0 <= raw_paid_late_at <= MAX_UNIX_TIMESTAMP)
            ):
                raise _validation_error(
                    "invalid_invoice_response",
                    "Response paid_late_at must be a Unix epoch integer.",
                )
        if raw_paid_late is False and raw_paid_late_at is not None:
            raise _validation_error(
                "invalid_invoice_response",
                "Response paid_late=false contradicts paid_late_at.",
            )
        if raw_paid_late is True or raw_paid_late_at is not None:
            if isinstance(inv_status, str) and inv_status not in LATE_PAYMENT_ALLOWED_STATUSES:
                raise _validation_error(
                    "invalid_invoice_response",
                    "Response paid_late metadata is only permitted on expired or underpaid invoices.",
                )
            if raw_is_final is False:
                raise _validation_error(
                    "invalid_invoice_response",
                    "Response paid_late metadata requires is_final=true.",
                )
            raw_exp = data.get("expires_at")
            if raw_exp is None and isinstance(payment, Mapping):
                raw_exp = payment.get("expires_at")
            if (
                raw_paid_late_at is not None
                and isinstance(raw_exp, int)
                and not isinstance(raw_exp, bool)
                and raw_paid_late_at < raw_exp
            ):
                raise _validation_error(
                    "invalid_invoice_response",
                    "Response paid_late_at must be >= expires_at.",
                )
        return dict(data)

    def create_invoice(
        self,
        *,
        project_id: str,
        amount: str,
        currency: str,
        external_order_id: str,
        network: str | None = None,
        customer_fee_percent: int | None = None,
        client_id: str | None = None,
        products: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Create a Paymos invoice via ``POST /v1/invoices``."""
        try:
            valid_project = validate_project_id(project_id)
            valid_amount = validate_decimal_amount(amount, currency, allow_zero=False)
        except ValueError as exc:
            raise _validation_error("invalid_invoice", "Invalid project_id, amount, or currency.") from exc

        valid_external_order_id = _validate_external_id_value(
            external_order_id,
            field_name="external_order_id",
            max_len=128,
            disallow_lowercase_widget_prefix=True,
        )

        payload: dict[str, Any] = {
            "project_id": valid_project,
            "amount": valid_amount,
            "currency": currency,
            "external_order_id": valid_external_order_id,
        }

        if network is not None:
            if is_fiat_currency(currency):
                raise _validation_error(
                    "fiat_network_forbidden",
                    "network must not be specified when invoicing in a fiat currency.",
                )
            if not is_deposit_network(network) or not is_asset_compatible_with_network(
                currency, network, for_withdrawal=False
            ):
                raise _validation_error(
                    "incompatible_asset_network",
                    "Specified network is incompatible with currency.",
                )
            payload["network"] = network

        if customer_fee_percent is not None:
            if (
                isinstance(customer_fee_percent, bool)
                or not isinstance(customer_fee_percent, int)
                or not (0 <= customer_fee_percent <= 100)
            ):
                raise _validation_error(
                    "invalid_customer_fee_percent",
                    "customer_fee_percent must be a strict integer from 0 to 100.",
                )
            payload["customer_fee_percent"] = customer_fee_percent

        if client_id is not None:
            payload["client_id"] = _validate_client_id_value(client_id, max_len=200)

        if products is not None:
            payload["products"] = _validate_products(products, currency)

        resp = self.request_json("POST", "/v1/invoices", json_body=payload)
        return self._validate_invoice_response(resp)

    def get_invoice(self, invoice_id: str) -> dict[str, Any]:
        """Fetch an invoice via ``GET /v1/invoices/{id}``."""
        try:
            seg = encode_path_segment(invoice_id, field_name="invoice_id")
        except ValueError as exc:
            raise _validation_error("invalid_invoice_id", "Invalid invoice_id.") from exc
        return self._validate_invoice_response(self.request_json("GET", f"/v1/invoices/{seg}"))

    def list_invoices(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        project_id: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
        extra_params: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """List invoices via ``GET /v1/invoices`` enforcing the closed 7-param allowlist (NO client_id)."""
        merged = _merge_extra_params(
            {
                "limit": limit,
                "cursor": cursor,
                "project_id": project_id,
                "status": status,
                "external_order_id": external_order_id,
                "created_from": created_from,
                "created_to": created_to,
            },
            extra_params,
            INVOICE_LIST_ALLOWED_PARAMS,
            "GET /v1/invoices",
        )
        params: dict[str, Any] = {}
        if merged["limit"] is not None:
            params["limit"] = _validate_limit(merged["limit"])
        if merged["cursor"] is not None:
            params["cursor"] = _validate_cursor(merged["cursor"])
        if merged["project_id"] is not None:
            try:
                params["project_id"] = validate_project_id(merged["project_id"])
            except ValueError as exc:
                raise _validation_error("invalid_project_id", "Invalid project_id.") from exc
        if merged["status"] is not None:
            params["status"] = _validate_status_filter(merged["status"], _INVOICE_STATUS_SET, "invoice")
        if merged["external_order_id"] is not None:
            params["external_order_id"] = _validate_external_id_value(
                merged["external_order_id"],
                field_name="external_order_id",
                max_len=128,
                disallow_lowercase_widget_prefix=False,
            )
        c_from = (
            _validate_list_unix_ts(merged["created_from"], "created_from")
            if merged["created_from"] is not None
            else None
        )
        c_to = (
            _validate_list_unix_ts(merged["created_to"], "created_to")
            if merged["created_to"] is not None
            else None
        )
        if c_from is not None:
            params["created_from"] = c_from
        if c_to is not None:
            params["created_to"] = c_to
        if c_from is not None and c_to is not None and c_from >= c_to:
            raise _validation_error("invalid_range", "created_from must be strictly less than created_to.")
        data = self.request_json("GET", "/v1/invoices", query=params)
        if not isinstance(data, Mapping) or not isinstance(data.get("items"), list):
            raise _validation_error("invalid_list_response", "Expected object with items list.")
        return {
            **dict(data),
            "items": [self._validate_invoice_response(it) for it in data["items"]],
        }

    def iter_invoices(self, *, max_pages: int = DEFAULT_MAX_PAGES, **filters: Any) -> Iterator[dict[str, Any]]:
        yield from self._paginate(self.list_invoices, max_pages=max_pages, filters=filters)

    def confirm_invoice_payment(self, invoice_id: str, *, currency: str, network: str) -> dict[str, Any]:
        """Confirm crypto asset + network selection via ``POST /v1/invoices/{id}/confirm-payment``."""
        try:
            seg = encode_path_segment(invoice_id, field_name="invoice_id")
        except ValueError as exc:
            raise _validation_error("invalid_invoice_id", "Invalid invoice_id.") from exc
        if not is_crypto_currency(currency):
            raise _validation_error("invalid_currency", "confirm-payment currency must be a supported crypto asset.")
        if not is_deposit_network(network) or not is_asset_compatible_with_network(
            currency, network, for_withdrawal=False
        ):
            raise _validation_error("incompatible_asset_network", "currency is not supported on network.")
        resp = self.request_json(
            "POST",
            f"/v1/invoices/{seg}/confirm-payment",
            json_body={"currency": currency, "network": network},
        )
        return self._validate_invoice_response(resp)

    def cancel_invoice(self, invoice_id: str, *, reason: str) -> dict[str, Any]:
        """Cancel an ``awaiting_client`` invoice via ``POST /v1/invoices/{id}/cancel`` (reason required)."""
        try:
            seg = encode_path_segment(invoice_id, field_name="invoice_id")
        except ValueError as exc:
            raise _validation_error("invalid_invoice_id", "Invalid invoice_id.") from exc
        valid_reason = _validate_cancel_reason(reason)
        resp = self.request_json("POST", f"/v1/invoices/{seg}/cancel", json_body={"reason": valid_reason})
        return self._validate_invoice_response(resp)

    # ------------------------------------------------------------------
    # Payment Channels & Deposit Feed (Payment pk_* key ONLY)
    # ------------------------------------------------------------------

    def _validate_payment_channel_response(self, data: Any) -> dict[str, Any]:
        if not isinstance(data, Mapping):
            raise _validation_error("invalid_channel", "Payment channel response must be an object.")
        raw_id = data.get("payment_channel_id") if data.get("payment_channel_id") is not None else data.get("id")
        if raw_id is not None:
            try:
                validate_payment_channel_id(raw_id)
            except ValueError as exc:
                raise _validation_error("invalid_channel", "Payment channel id is invalid.") from exc
        if data.get("is_test") is not None:
            if not isinstance(data["is_test"], bool) or data["is_test"] != self.is_sandbox:
                raise _validation_error("environment_mismatch", "Channel is_test mismatch.")
        ch_status = data.get("status")
        if ch_status is not None and ch_status not in _PAYMENT_CHANNEL_STATUS_SET:
            raise _validation_error("invalid_channel_status", "Unsupported payment channel status.")
        ch_net = data.get("network")
        if ch_net is not None and not is_payment_channel_network(ch_net):
            raise _validation_error("invalid_network", "Unsupported Payment Channel network (NEAR/SUI are deposit-only).")
        ch_cid = data.get("chain_id")
        if ch_cid is not None:
            if not is_valid_chain_id(ch_cid, is_test=self.is_sandbox):
                raise _validation_error("invalid_chain_id", "Channel chain_id is invalid for client environment.")
            if isinstance(ch_net, str) and not is_network_chain_id_compatible(
                ch_net, ch_cid, is_test=self.is_sandbox
            ):
                raise _validation_error(
                    "incompatible_network_chain_id",
                    "Channel chain_id does not match network.",
                )
        if ch_status == "provisioning":
            if data.get("address") is not None or data.get("minimum_deposit") is not None:
                raise _validation_error(
                    "invalid_provisioning_channel",
                    "Provisioning payment channel must omit or null address and minimum_deposit.",
                )
        elif data.get("minimum_deposit") is not None and not is_valid_non_negative_decimal_amount(
            data["minimum_deposit"]
        ):
            raise _validation_error("invalid_channel", "Channel minimum_deposit must be a canonical decimal string.")

        networks = data.get("networks")
        if networks is not None:
            if not isinstance(networks, list):
                raise _validation_error("invalid_channel", "Channel networks must be a JSON array.")
            for net_entry in networks:
                if not isinstance(net_entry, Mapping):
                    raise _validation_error("invalid_channel", "Channel network entry must be an object.")
                n_code = net_entry.get("network")
                if n_code is not None and not is_payment_channel_network(n_code):
                    raise _validation_error(
                        "invalid_network",
                        "Unsupported Payment Channel network (NEAR/SUI are deposit-only).",
                    )
                n_cid = net_entry.get("chain_id")
                if n_cid is not None:
                    if not is_valid_chain_id(n_cid, is_test=self.is_sandbox):
                        raise _validation_error("invalid_chain_id", "Channel network chain_id is invalid.")
                    if isinstance(n_code, str) and not is_network_chain_id_compatible(
                        n_code, n_cid, is_test=self.is_sandbox
                    ):
                        raise _validation_error(
                            "incompatible_network_chain_id",
                            "Channel network chain_id does not match network.",
                        )
                raw_net_status = net_entry.get("status")
                if raw_net_status is not None and raw_net_status not in _PAYMENT_CHANNEL_STATUS_SET:
                    raise _validation_error("invalid_channel_status", "Unsupported channel network status.")
                is_prov = (ch_status == "provisioning") or (raw_net_status == "provisioning")
                if is_prov:
                    if net_entry.get("address") is not None or net_entry.get("minimum_deposit") is not None:
                        raise _validation_error(
                            "invalid_provisioning_channel",
                            "Provisioning network entry must omit or null address and minimum_deposit.",
                        )
                elif net_entry.get("minimum_deposit") is not None and not is_valid_non_negative_decimal_amount(
                    net_entry["minimum_deposit"]
                ):
                    raise _validation_error(
                        "invalid_channel",
                        "Network minimum_deposit must be a canonical decimal string.",
                    )
                tokens = net_entry.get("tokens")
                if tokens is not None:
                    if not isinstance(tokens, list):
                        raise _validation_error("invalid_channel", "Channel network tokens must be a JSON array.")
                    for tok in tokens:
                        if isinstance(tok, str):
                            if not is_crypto_currency(tok):
                                raise _validation_error("invalid_currency", "Unsupported channel token currency.")
                            if isinstance(n_code, str) and not is_asset_compatible_with_network(
                                tok, n_code, for_withdrawal=True
                            ):
                                raise _validation_error(
                                    "incompatible_asset_network",
                                    "Channel token is incompatible with channel network.",
                                )
                        elif isinstance(tok, Mapping):
                            t_curr = tok.get("currency") or tok.get("symbol") or tok.get("asset")
                            if t_curr is not None:
                                if not isinstance(t_curr, str) or not is_crypto_currency(t_curr):
                                    raise _validation_error("invalid_currency", "Unsupported channel token currency.")
                                if isinstance(n_code, str) and not is_asset_compatible_with_network(
                                    t_curr, n_code, for_withdrawal=True
                                ):
                                    raise _validation_error(
                                        "incompatible_asset_network",
                                        "Channel token is incompatible with channel network.",
                                    )
                            raw_tok_status = tok.get("status")
                            if raw_tok_status is not None and raw_tok_status not in _PAYMENT_CHANNEL_STATUS_SET:
                                raise _validation_error(
                                    "invalid_channel_status",
                                    "Unsupported channel network token status.",
                                )
                            tok_prov = is_prov or (raw_tok_status == "provisioning")
                            if tok_prov and (
                                tok.get("address") is not None or tok.get("minimum_deposit") is not None
                            ):
                                raise _validation_error(
                                    "invalid_provisioning_channel",
                                    "Provisioning network token must omit or null address and minimum_deposit.",
                                )
                            if not tok_prov and tok.get("minimum_deposit") is not None and not is_valid_non_negative_decimal_amount(
                                tok["minimum_deposit"]
                            ):
                                raise _validation_error(
                                    "invalid_channel",
                                    "Token minimum_deposit must be a canonical decimal string.",
                                )
                        else:
                            raise _validation_error("invalid_channel", "Channel token entry must be a string or object.")

        tokens_top = data.get("tokens")
        if tokens_top is not None:
            if not isinstance(tokens_top, list):
                raise _validation_error("invalid_channel", "Channel tokens must be a JSON array.")
            for tok in tokens_top:
                if isinstance(tok, str):
                    if not is_crypto_currency(tok):
                        raise _validation_error("invalid_currency", "Unsupported channel token currency.")
                    if isinstance(ch_net, str) and not is_asset_compatible_with_network(
                        tok, ch_net, for_withdrawal=True
                    ):
                        raise _validation_error(
                            "incompatible_asset_network",
                            "Channel token is incompatible with channel network.",
                        )
                elif isinstance(tok, Mapping):
                    t_net = tok.get("network") if tok.get("network") is not None else ch_net
                    if t_net is not None and not is_payment_channel_network(t_net):
                        raise _validation_error("invalid_network", "Unsupported channel token network.")
                    t_curr = tok.get("currency") or tok.get("symbol") or tok.get("asset")
                    if t_curr is not None:
                        if not isinstance(t_curr, str) or not is_crypto_currency(t_curr):
                            raise _validation_error("invalid_currency", "Unsupported channel token currency.")
                        if isinstance(t_net, str) and not is_asset_compatible_with_network(
                            t_curr, t_net, for_withdrawal=True
                        ):
                            raise _validation_error(
                                "incompatible_asset_network",
                                "Channel token is incompatible with channel network.",
                            )
                    raw_top_tok_status = tok.get("status")
                    if raw_top_tok_status is not None and raw_top_tok_status not in _PAYMENT_CHANNEL_STATUS_SET:
                        raise _validation_error(
                            "invalid_channel_status",
                            "Unsupported channel token status.",
                        )
                    tok_prov = (ch_status == "provisioning") or (raw_top_tok_status == "provisioning")
                    if tok_prov and (
                        tok.get("address") is not None or tok.get("minimum_deposit") is not None
                    ):
                        raise _validation_error(
                            "invalid_provisioning_channel",
                            "Provisioning channel token must omit or null address and minimum_deposit.",
                        )
                    if not tok_prov and tok.get("minimum_deposit") is not None and not is_valid_non_negative_decimal_amount(
                        tok["minimum_deposit"]
                    ):
                        raise _validation_error(
                            "invalid_channel",
                            "Token minimum_deposit must be a canonical decimal string.",
                        )
                else:
                    raise _validation_error("invalid_channel", "Channel token entry must be a string or object.")
        return dict(data)

    def create_payment_channel(self, *, project_id: str, external_id: str) -> dict[str, Any]:
        """Create or retrieve a Payment Channel via ``POST /v1/payment-channels`` (NO ``wgt_`` ban)."""
        try:
            valid_project = validate_project_id(project_id)
        except ValueError as exc:
            raise _validation_error("invalid_project_id", "Invalid project_id.") from exc
        valid_ext = _validate_external_id_value(
            external_id,
            field_name="external_id",
            max_len=128,
            disallow_lowercase_widget_prefix=False,
        )
        resp = self.request_json(
            "POST",
            "/v1/payment-channels",
            json_body={"project_id": valid_project, "external_id": valid_ext},
        )
        return self._validate_payment_channel_response(resp)

    def get_payment_channel(self, payment_channel_id: str) -> dict[str, Any]:
        try:
            seg = encode_path_segment(payment_channel_id, field_name="payment_channel_id")
        except ValueError as exc:
            raise _validation_error("invalid_payment_channel_id", "Invalid payment_channel_id.") from exc
        return self._validate_payment_channel_response(
            self.request_json("GET", f"/v1/payment-channels/{seg}")
        )

    def list_payment_channels(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        project_id: str | None = None,
        external_id: str | None = None,
        status: str | Sequence[str] | None = None,
        extra_params: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        merged = _merge_extra_params(
            {
                "limit": limit,
                "cursor": cursor,
                "project_id": project_id,
                "external_id": external_id,
                "status": status,
            },
            extra_params,
            PAYMENT_CHANNEL_LIST_ALLOWED_PARAMS,
            "GET /v1/payment-channels",
        )
        params: dict[str, Any] = {}
        if merged["limit"] is not None:
            params["limit"] = _validate_limit(merged["limit"])
        if merged["cursor"] is not None:
            params["cursor"] = _validate_cursor(merged["cursor"])
        if merged["project_id"] is not None:
            try:
                params["project_id"] = validate_project_id(merged["project_id"])
            except ValueError as exc:
                raise _validation_error("invalid_project_id", "Invalid project_id.") from exc
        if merged["external_id"] is not None:
            params["external_id"] = _validate_external_id_value(
                merged["external_id"],
                field_name="external_id",
                max_len=128,
                disallow_lowercase_widget_prefix=False,
            )
        if merged["status"] is not None:
            params["status"] = _validate_status_filter(
                merged["status"], _PAYMENT_CHANNEL_STATUS_SET, "payment channel"
            )
        data = self.request_json("GET", "/v1/payment-channels", query=params)
        if not isinstance(data, Mapping) or not isinstance(data.get("items"), list):
            raise _validation_error("invalid_list_response", "Expected object with items list.")
        return {
            **dict(data),
            "items": [self._validate_payment_channel_response(it) for it in data["items"]],
        }

    def iter_payment_channels(
        self, *, max_pages: int = DEFAULT_MAX_PAGES, **filters: Any
    ) -> Iterator[dict[str, Any]]:
        yield from self._paginate(self.list_payment_channels, max_pages=max_pages, filters=filters)

    def block_payment_channel(self, payment_channel_id: str) -> dict[str, Any]:
        try:
            seg = encode_path_segment(payment_channel_id, field_name="payment_channel_id")
        except ValueError as exc:
            raise _validation_error("invalid_payment_channel_id", "Invalid payment_channel_id.") from exc
        return self._validate_payment_channel_response(
            self.request_json("POST", f"/v1/payment-channels/{seg}/block")
        )

    def unblock_payment_channel(self, payment_channel_id: str) -> dict[str, Any]:
        try:
            seg = encode_path_segment(payment_channel_id, field_name="payment_channel_id")
        except ValueError as exc:
            raise _validation_error("invalid_payment_channel_id", "Invalid payment_channel_id.") from exc
        return self._validate_payment_channel_response(
            self.request_json("POST", f"/v1/payment-channels/{seg}/unblock")
        )

    def _validate_deposit_item(self, item: Any) -> dict[str, Any]:
        if not isinstance(item, Mapping):
            raise _validation_error("invalid_deposit", "Deposit entry must be a JSON object.")
        dep_id = item.get("id") if item.get("id") is not None else item.get("deposit_id")
        if dep_id is not None:
            try:
                validate_payment_channel_deposit_id(dep_id)
            except ValueError as exc:
                raise _validation_error("invalid_deposit", "Deposit item has invalid deposit_id.") from exc
        if not isinstance(item.get("is_test"), bool):
            raise _validation_error("invalid_deposit", "Deposit item requires strict boolean is_test.")
        if item["is_test"] != self.is_sandbox:
            raise _validation_error("environment_mismatch", "Deposit is_test does not match client environment.")
        raw_status = item.get("status")
        if raw_status is not None:
            if not isinstance(raw_status, str) or raw_status not in _PAYMENT_CHANNEL_DEPOSIT_STATUS_SET:
                raise _validation_error("invalid_deposit_status", "Unsupported payment channel deposit status.")
        raw_is_final = item.get("is_final")
        if not isinstance(raw_is_final, bool):
            raise _validation_error("invalid_deposit", "Deposit item requires strict boolean is_final.")
        if raw_status is not None and raw_is_final != (raw_status == "confirmed"):
            raise _validation_error(
                "inconsistent_is_final",
                "Deposit is_final must strictly equal (status == 'confirmed').",
            )
        for field in _DEPOSIT_MONETARY_FIELDS:
            if field in item and item[field] is not None:
                if not isinstance(item[field], str) or not is_valid_non_negative_decimal_amount(item[field]):
                    raise _validation_error(
                        "invalid_deposit",
                        f"Deposit monetary field '{field}' must be a canonical decimal string.",
                    )
        d_curr = item.get("currency")
        if d_curr is not None and (not isinstance(d_curr, str) or not is_crypto_currency(d_curr)):
            raise _validation_error("invalid_currency", "Unsupported payment channel deposit currency.")
        d_net = item.get("network")
        d_cid = item.get("chain_id")
        if d_net is not None and not is_payment_channel_network(d_net):
            raise _validation_error("invalid_network", "Unsupported payment channel deposit network.")
        if (
            isinstance(d_curr, str)
            and isinstance(d_net, str)
            and not is_asset_compatible_with_network(d_curr, d_net, for_withdrawal=True)
        ):
            raise _validation_error(
                "incompatible_asset_network",
                "Deposit currency is incompatible with payment channel network.",
            )
        if d_cid is not None:
            if not is_valid_chain_id(d_cid, is_test=self.is_sandbox):
                raise _validation_error("invalid_chain_id", "Deposit chain_id is invalid for client environment.")
            if isinstance(d_net, str) and not is_network_chain_id_compatible(
                d_net, d_cid, is_test=self.is_sandbox
            ):
                raise _validation_error(
                    "incompatible_network_chain_id",
                    "Deposit chain_id does not match network.",
                )
        return dict(item)

    def _validate_deposit_feed_response(self, data: Any) -> dict[str, Any]:
        if not isinstance(data, Mapping) or not isinstance(data.get("items"), list):
            raise _validation_error("invalid_deposit_feed", "Deposit feed response must contain items list.")
        next_cursor = data.get("next_cursor")
        if not isinstance(next_cursor, str) or not next_cursor or contains_control_char(next_cursor):
            raise _validation_error(
                "invalid_deposit_feed",
                "GET /v1/payment-channel-deposits requires a non-null non-empty next_cursor.",
            )
        blocked = data.get("blocked")
        clean_blocked: dict[str, Any] | None = None
        if blocked is not None:
            if not isinstance(blocked, Mapping):
                raise _validation_error("invalid_deposit_feed", "blocked must be an object or null.")
            dep_id = blocked.get("deposit_id")
            reason = blocked.get("reason")
            if (
                not isinstance(dep_id, str)
                or not dep_id
                or not isinstance(reason, str)
                or not reason
            ):
                raise _validation_error(
                    "invalid_deposit_feed",
                    "blocked requires paired non-empty deposit_id and reason.",
                )
            try:
                validate_payment_channel_deposit_id(dep_id)
            except ValueError as exc:
                raise _validation_error("invalid_deposit_feed", "blocked.deposit_id is invalid.") from exc
            clean_blocked = dict(blocked)
        items = [self._validate_deposit_item(it) for it in data["items"]]
        return {
            **dict(data),
            "items": items,
            "next_cursor": next_cursor,
            "blocked": clean_blocked,
        }

    def get_payment_channel_deposit(self, deposit_id: str) -> dict[str, Any]:
        """Fetch a single payment channel deposit via ``GET /v1/payment-channel-deposits/{id}``."""
        try:
            seg = encode_path_segment(deposit_id, field_name="deposit_id")
        except ValueError as exc:
            raise _validation_error("invalid_deposit_id", "Invalid deposit_id.") from exc
        return self._validate_deposit_item(
            self.request_json("GET", f"/v1/payment-channel-deposits/{seg}")
        )

    def list_payment_channel_deposits(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        project_id: str | None = None,
        payment_channel_id: str | None = None,
        confirmed_from: int | None = None,
        extra_params: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Fetch a page from ``GET /v1/payment-channel-deposits`` enforcing the closed 5-param allowlist."""
        merged = _merge_extra_params(
            {
                "limit": limit,
                "cursor": cursor,
                "project_id": project_id,
                "payment_channel_id": payment_channel_id,
                "confirmed_from": confirmed_from,
            },
            extra_params,
            PAYMENT_CHANNEL_DEPOSIT_LIST_ALLOWED_PARAMS,
            "GET /v1/payment-channel-deposits",
        )
        params: dict[str, Any] = {}
        if merged["limit"] is not None:
            params["limit"] = _validate_limit(merged["limit"])
        if merged["cursor"] is not None:
            params["cursor"] = _validate_cursor(merged["cursor"])
        if merged["project_id"] is not None:
            try:
                params["project_id"] = validate_project_id(merged["project_id"])
            except ValueError as exc:
                raise _validation_error("invalid_project_id", "Invalid project_id.") from exc
        if merged["payment_channel_id"] is not None:
            try:
                params["payment_channel_id"] = validate_payment_channel_id(merged["payment_channel_id"])
            except ValueError as exc:
                raise _validation_error("invalid_payment_channel_id", "Invalid payment_channel_id.") from exc
        if merged["confirmed_from"] is not None:
            params["confirmed_from"] = _validate_list_unix_ts(merged["confirmed_from"], "confirmed_from")

        data = self.request_json("GET", "/v1/payment-channel-deposits", query=params)
        return self._validate_deposit_feed_response(data)

    def fetch_deposit_feed_batch(
        self,
        *,
        cursor: str | None = None,
        limit: int | None = None,
        project_id: str | None = None,
        payment_channel_id: str | None = None,
        confirmed_from: int | None = None,
        max_pages: int = DEFAULT_MAX_PAGES,
    ) -> DepositFeedBatch:
        """Fetch bounded consecutive pages of ``GET /v1/payment-channel-deposits`` preserving ``confirmed_from`` on page 2+."""
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not (1 <= max_pages <= MAX_ALLOWED_PAGES):
            raise _validation_error("invalid_max_pages", "max_pages must be between 1 and 1000.")
        all_items: list[dict[str, Any]] = []
        current_cursor = cursor
        last_cursor = ""
        blocked: dict[str, Any] | None = None
        pages = 0
        seen_cursors: set[str] = set()
        if current_cursor is not None:
            seen_cursors.add(current_cursor)

        for _ in range(max_pages):
            page = self.list_payment_channel_deposits(
                limit=limit,
                cursor=current_cursor,
                project_id=project_id,
                payment_channel_id=payment_channel_id,
                confirmed_from=confirmed_from,
            )
            pages += 1
            items = page["items"]
            all_items.extend(items)
            next_cursor = page["next_cursor"]
            last_cursor = next_cursor
            blocked = page.get("blocked")
            if blocked is not None or not items:
                break
            if next_cursor == current_cursor:
                # Monotonic deposit feed watermark may repeat the same next_cursor when caught up.
                break
            if next_cursor in seen_cursors:
                raise _validation_error("repeated_cursor", "Pagination returned a repeated next_cursor.")
            seen_cursors.add(next_cursor)
            current_cursor = next_cursor

        return DepositFeedBatch(
            items=tuple(all_items),
            next_cursor=last_cursor,
            blocked=blocked,
            pages_fetched=pages,
        )

    def iter_payment_channel_deposits(
        self,
        *,
        max_pages: int = DEFAULT_MAX_PAGES,
        **filters: Any,
    ) -> Iterator[dict[str, Any]]:
        batch = self.fetch_deposit_feed_batch(max_pages=max_pages, **filters)
        yield from batch.items

    # ------------------------------------------------------------------
    # Withdrawals (Payout rk_* key ONLY)
    # ------------------------------------------------------------------

    def _validate_withdrawal_response(self, data: Any) -> dict[str, Any]:
        if not isinstance(data, Mapping):
            raise _validation_error("invalid_withdrawal_response", "Withdrawal response must be an object.")
        raw_wid = data.get("withdrawal_id") if data.get("withdrawal_id") is not None else data.get("id")
        if raw_wid is not None:
            try:
                validate_withdrawal_id(raw_wid)
            except ValueError as exc:
                raise _validation_error("invalid_withdrawal_response", "Invalid withdrawal_id in response.") from exc
        raw_is_test = data.get("is_test")
        if raw_is_test is not None:
            if not isinstance(raw_is_test, bool):
                raise _validation_error("invalid_withdrawal_response", "Withdrawal is_test must be a strict bool.")
            if raw_is_test != self.is_sandbox:
                raise _validation_error(
                    "environment_mismatch",
                    "Withdrawal is_test does not match client environment.",
                )
        w_status = data.get("status")
        if w_status is not None and (not isinstance(w_status, str) or w_status not in _WITHDRAWAL_STATUS_SET):
            raise _validation_error("invalid_withdrawal_response", "Unsupported withdrawal status in response.")
        raw_is_final = data.get("is_final")
        if raw_is_final is not None:
            if not isinstance(raw_is_final, bool):
                raise _validation_error("invalid_withdrawal_response", "Withdrawal is_final must be a strict bool.")
            if isinstance(w_status, str) and raw_is_final != (w_status in _TERMINAL_WITHDRAWAL_STATUS_SET):
                raise _validation_error(
                    "invalid_withdrawal_response",
                    "Withdrawal is_final contradicts withdrawal status.",
                )
        w_curr = data.get("currency")
        if w_curr is not None and (not isinstance(w_curr, str) or not is_crypto_currency(w_curr)):
            raise _validation_error("invalid_currency", "Unsupported withdrawal currency in response.")
        w_net = data.get("network")
        if w_net is not None and not is_withdrawal_network(w_net):
            raise _validation_error("invalid_network", "Unsupported withdrawal network in response.")
        if (
            isinstance(w_curr, str)
            and isinstance(w_net, str)
            and not is_asset_compatible_with_network(w_curr, w_net, for_withdrawal=True)
        ):
            raise _validation_error(
                "incompatible_asset_network",
                "Withdrawal currency is incompatible with withdrawal network.",
            )
        w_cid = data.get("chain_id")
        if w_cid is not None:
            if not is_valid_chain_id(w_cid, is_test=self.is_sandbox):
                raise _validation_error("invalid_chain_id", "Withdrawal chain_id is invalid for environment.")
            if isinstance(w_net, str) and not is_network_chain_id_compatible(
                w_net, w_cid, is_test=self.is_sandbox
            ):
                raise _validation_error(
                    "incompatible_network_chain_id",
                    "Withdrawal chain_id does not match network.",
                )
        for amt_field in ("amount", "fee", "net_amount"):
            if data.get(amt_field) is not None and not is_valid_non_negative_decimal_amount(data[amt_field]):
                raise _validation_error(
                    "invalid_withdrawal_response",
                    f"Withdrawal field '{amt_field}' must be a canonical non-negative decimal string.",
                )
        return dict(data)

    def create_withdrawal(
        self,
        *,
        destination_address: str,
        network: str,
        currency: str,
        amount: str,
        external_order_id: str,
    ) -> dict[str, Any]:
        """Create a withdrawal via ``POST /v1/withdrawals`` (5 fields ONLY; Payout ``rk_*`` key ONLY)."""
        if not isinstance(destination_address, str) or not destination_address.strip():
            raise _validation_error("invalid_destination_address", "destination_address is required.")
        if contains_control_char(destination_address) or contains_lone_surrogate(destination_address):
            raise _validation_error("invalid_destination_address", "destination_address contains disallowed chars.")
        if not is_withdrawal_network(network):
            raise _validation_error("invalid_network", "Unsupported Paymos withdrawal network.")
        if not is_asset_compatible_with_network(currency, network, for_withdrawal=True):
            raise _validation_error("incompatible_asset_network", "currency is not supported for withdrawal on network.")
        if network == "TRC20" and not is_valid_tron_address(destination_address):
            raise _validation_error(
                "invalid_tron_address",
                "TRC20 destination_address must pass Base58Check (0x41 prefix + double-SHA-256).",
            )
        try:
            valid_amount = _validate_onchain_crypto_amount(amount, currency, allow_zero=False)
        except ValueError as exc:
            raise _validation_error("invalid_amount", "Invalid withdrawal amount.") from exc
        valid_ext = _validate_external_id_value(
            external_order_id,
            field_name="external_order_id",
            max_len=200,
            disallow_lowercase_widget_prefix=False,
        )

        payload = {
            "destination_address": destination_address,
            "network": network,
            "currency": currency,
            "amount": valid_amount,
            "external_order_id": valid_ext,
        }
        resp = self.request_json("POST", "/v1/withdrawals", json_body=payload)
        return self._validate_withdrawal_response(resp)

    def get_withdrawal(self, withdrawal_id: str) -> dict[str, Any]:
        try:
            seg = encode_path_segment(withdrawal_id, field_name="withdrawal_id")
        except ValueError as exc:
            raise _validation_error("invalid_withdrawal_id", "Invalid withdrawal_id.") from exc
        return self._validate_withdrawal_response(self.request_json("GET", f"/v1/withdrawals/{seg}"))

    def list_withdrawals(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
        extra_params: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """List withdrawals via ``GET /v1/withdrawals`` enforcing the closed 6-param allowlist (NO currency/network)."""
        merged = _merge_extra_params(
            {
                "limit": limit,
                "cursor": cursor,
                "status": status,
                "external_order_id": external_order_id,
                "created_from": created_from,
                "created_to": created_to,
            },
            extra_params,
            WITHDRAWAL_LIST_ALLOWED_PARAMS,
            "GET /v1/withdrawals",
        )
        params: dict[str, Any] = {}
        if merged["limit"] is not None:
            params["limit"] = _validate_limit(merged["limit"])
        if merged["cursor"] is not None:
            params["cursor"] = _validate_cursor(merged["cursor"])
        if merged["status"] is not None:
            params["status"] = _validate_status_filter(
                merged["status"], _WITHDRAWAL_STATUS_SET, "withdrawal"
            )
        if merged["external_order_id"] is not None:
            params["external_order_id"] = _validate_external_id_value(
                merged["external_order_id"],
                field_name="external_order_id",
                max_len=200,
                disallow_lowercase_widget_prefix=False,
            )
        c_from = (
            _validate_list_unix_ts(merged["created_from"], "created_from")
            if merged["created_from"] is not None
            else None
        )
        c_to = (
            _validate_list_unix_ts(merged["created_to"], "created_to")
            if merged["created_to"] is not None
            else None
        )
        if c_from is not None:
            params["created_from"] = c_from
        if c_to is not None:
            params["created_to"] = c_to
        if c_from is not None and c_to is not None and c_from >= c_to:
            raise _validation_error("invalid_range", "created_from must be strictly less than created_to.")
        data = self.request_json("GET", "/v1/withdrawals", query=params)
        if not isinstance(data, Mapping) or not isinstance(data.get("items"), list):
            raise _validation_error("invalid_list_response", "Expected object with items list.")
        return {
            **dict(data),
            "items": [self._validate_withdrawal_response(it) for it in data["items"]],
        }

    def iter_withdrawals(self, *, max_pages: int = DEFAULT_MAX_PAGES, **filters: Any) -> Iterator[dict[str, Any]]:
        yield from self._paginate(self.list_withdrawals, max_pages=max_pages, filters=filters)

    def cancel_withdrawal(self, withdrawal_id: str, *, reason: str) -> dict[str, Any]:
        """Cancel a withdrawal via ``POST /v1/withdrawals/{id}/cancel`` (Payout ``rk_*`` key ONLY; reason required)."""
        try:
            seg = encode_path_segment(withdrawal_id, field_name="withdrawal_id")
        except ValueError as exc:
            raise _validation_error("invalid_withdrawal_id", "Invalid withdrawal_id.") from exc
        valid_reason = _validate_cancel_reason(reason)
        resp = self.request_json(
            "POST", f"/v1/withdrawals/{seg}/cancel", json_body={"reason": valid_reason}
        )
        return self._validate_withdrawal_response(resp)

    # ------------------------------------------------------------------
    # Refunds (Payment pk_* key ONLY; RFC 3339 period filters)
    # ------------------------------------------------------------------

    def _validate_refund_response(self, data: Any) -> dict[str, Any]:
        if not isinstance(data, Mapping):
            raise _validation_error("invalid_refund_response", "Refund response must be an object.")
        raw_is_test = data.get("is_test")
        if not isinstance(raw_is_test, bool):
            raise _validation_error(
                "invalid_refund_response",
                "Refund response requires a strict boolean is_test field.",
            )
        if raw_is_test != self.is_sandbox:
            raise _validation_error(
                "environment_mismatch",
                "Refund is_test does not match client environment.",
            )
        raw_rid = (
            data.get("refund_id")
            if data.get("refund_id") is not None
            else (data.get("withdrawal_id") if data.get("withdrawal_id") is not None else data.get("id"))
        )
        if raw_rid is not None:
            try:
                validate_refund_id(raw_rid)
            except ValueError as exc:
                raise _validation_error("invalid_refund_response", "Invalid refund id in response.") from exc
        r_status = data.get("status")
        if r_status is not None and (not isinstance(r_status, str) or r_status not in _WITHDRAWAL_STATUS_SET):
            raise _validation_error("invalid_refund_response", "Unsupported refund status in response.")
        raw_is_final = data.get("is_final")
        if raw_is_final is not None:
            if not isinstance(raw_is_final, bool):
                raise _validation_error("invalid_refund_response", "Refund is_final must be a strict bool.")
            if isinstance(r_status, str) and raw_is_final != (r_status in _TERMINAL_WITHDRAWAL_STATUS_SET):
                raise _validation_error(
                    "invalid_refund_response",
                    "Refund is_final contradicts refund status.",
                )
        r_mode = data.get("mode")
        if r_mode is not None and (not isinstance(r_mode, str) or r_mode not in _REFUND_MODE_SET):
            raise _validation_error("invalid_refund_response", "Unsupported refund mode in response.")
        r_curr = data.get("currency")
        if r_curr is not None and (not isinstance(r_curr, str) or not is_crypto_currency(r_curr)):
            raise _validation_error("invalid_currency", "Unsupported refund currency in response.")
        r_net = data.get("network")
        if r_net is not None and not is_withdrawal_network(r_net):
            raise _validation_error("invalid_network", "Unsupported refund network in response.")
        if (
            isinstance(r_curr, str)
            and isinstance(r_net, str)
            and not is_asset_compatible_with_network(r_curr, r_net, for_withdrawal=True)
        ):
            raise _validation_error(
                "incompatible_asset_network",
                "Refund currency is incompatible with refund network.",
            )
        r_cid = data.get("chain_id")
        if r_cid is not None:
            if not is_valid_chain_id(r_cid, is_test=self.is_sandbox):
                raise _validation_error("invalid_chain_id", "Refund chain_id is invalid for environment.")
            if isinstance(r_net, str) and not is_network_chain_id_compatible(
                r_net, r_cid, is_test=self.is_sandbox
            ):
                raise _validation_error(
                    "incompatible_network_chain_id",
                    "Refund chain_id does not match network.",
                )
        for amt_field in ("amount", "fee", "net_amount"):
            if data.get(amt_field) is not None and not is_valid_non_negative_decimal_amount(data[amt_field]):
                raise _validation_error(
                    "invalid_refund_response",
                    f"Refund field '{amt_field}' must be a canonical non-negative decimal string.",
                )
        return dict(data)

    def create_refund(
        self,
        *,
        invoice_id: str,
        mode: str,
        external_order_id: str,
        extra_fields: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create a server-calculated refund via ``POST /v1/refunds``."""
        if extra_fields:
            raise _validation_error(
                "forbidden_refund_fields",
                "Refund payload only accepts invoice_id, mode, and external_order_id.",
            )
        try:
            valid_inv = validate_invoice_id(invoice_id)
        except ValueError as exc:
            raise _validation_error("invalid_invoice_id", "Invalid invoice_id.") from exc
        if not isinstance(mode, str) or mode not in _REFUND_MODE_SET:
            raise _validation_error("invalid_mode", "Refund mode must be 'full' or 'overpayment'.")
        valid_ext = _validate_external_id_value(
            external_order_id,
            field_name="external_order_id",
            max_len=200,
            disallow_lowercase_widget_prefix=False,
        )
        resp = self.request_json(
            "POST",
            "/v1/refunds",
            json_body={
                "invoice_id": valid_inv,
                "mode": mode,
                "external_order_id": valid_ext,
            },
        )
        return self._validate_refund_response(resp)

    def get_refund(self, refund_id: str) -> dict[str, Any]:
        try:
            seg = encode_path_segment(refund_id, field_name="refund_id")
        except ValueError as exc:
            raise _validation_error("invalid_refund_id", "Invalid refund_id.") from exc
        return self._validate_refund_response(self.request_json("GET", f"/v1/refunds/{seg}"))

    def list_refunds(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        invoice_id: str | None = None,
        status: str | Sequence[str] | None = None,
        created_from: str | None = None,
        created_to: str | None = None,
        extra_params: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """List refunds via ``GET /v1/refunds`` enforcing strict RFC 3339 ``created_from < created_to``."""
        merged = _merge_extra_params(
            {
                "limit": limit,
                "cursor": cursor,
                "invoice_id": invoice_id,
                "status": status,
                "created_from": created_from,
                "created_to": created_to,
            },
            extra_params,
            REFUND_LIST_ALLOWED_PARAMS,
            "GET /v1/refunds",
        )
        params: dict[str, Any] = {}
        if merged["limit"] is not None:
            params["limit"] = _validate_limit(merged["limit"])
        if merged["cursor"] is not None:
            params["cursor"] = _validate_cursor(merged["cursor"])
        if merged["invoice_id"] is not None:
            try:
                params["invoice_id"] = validate_invoice_id(merged["invoice_id"])
            except ValueError as exc:
                raise _validation_error("invalid_invoice_id", "Invalid invoice_id.") from exc
        if merged["status"] is not None:
            params["status"] = _validate_status_filter(
                merged["status"], _WITHDRAWAL_STATUS_SET, "refund"
            )
        dt_from: tuple[int, int] | None = None
        dt_to: tuple[int, int] | None = None
        if merged["created_from"] is not None:
            try:
                dt_from = parse_rfc3339_utc_ns(merged["created_from"], field_name="created_from")
            except ValueError as exc:
                raise _validation_error(
                    "invalid_timestamp",
                    "GET /v1/refunds created_from must be an RFC 3339 timestamp.",
                ) from exc
            params["created_from"] = merged["created_from"]
        if merged["created_to"] is not None:
            try:
                dt_to = parse_rfc3339_utc_ns(merged["created_to"], field_name="created_to")
            except ValueError as exc:
                raise _validation_error(
                    "invalid_timestamp",
                    "GET /v1/refunds created_to must be an RFC 3339 timestamp.",
                ) from exc
            params["created_to"] = merged["created_to"]
        if dt_from is not None and dt_to is not None and dt_from >= dt_to:
            raise _validation_error("invalid_range", "created_from must be strictly less than created_to.")
        data = self.request_json("GET", "/v1/refunds", query=params)
        if not isinstance(data, Mapping) or not isinstance(data.get("items"), list):
            raise _validation_error("invalid_list_response", "Expected object with items list.")
        return {
            **dict(data),
            "items": [self._validate_refund_response(it) for it in data["items"]],
        }

    def iter_refunds(self, *, max_pages: int = DEFAULT_MAX_PAGES, **filters: Any) -> Iterator[dict[str, Any]]:
        yield from self._paginate(self.list_refunds, max_pages=max_pages, filters=filters)

    # ------------------------------------------------------------------
    # Sandbox Simulators (*_test_* keys ONLY)
    # ------------------------------------------------------------------

    def simulate_sandbox_payment_channel_deposit(
        self,
        payment_channel_id: str,
        *,
        network: str,
        currency: str,
        amount: str,
        stage: str | None = None,
    ) -> dict[str, Any]:
        try:
            seg = encode_path_segment(payment_channel_id, field_name="payment_channel_id")
        except ValueError as exc:
            raise _validation_error("invalid_payment_channel_id", "Invalid payment_channel_id.") from exc
        if not is_payment_channel_network(network) or not is_asset_compatible_with_network(
            currency, network, for_withdrawal=True
        ):
            raise _validation_error("incompatible_asset_network", "currency is incompatible with payment channel network.")
        try:
            valid_amount = _validate_onchain_crypto_amount(amount, currency, allow_zero=False)
        except ValueError as exc:
            raise _validation_error("invalid_amount", "Invalid simulated deposit amount.") from exc
        body: dict[str, Any] = {
            "amount": valid_amount,
            "currency": currency,
            "network": network,
        }
        if stage is not None:
            if not isinstance(stage, str) or stage not in _SANDBOX_DEPOSIT_STAGES:
                raise _validation_error(
                    "invalid_stage",
                    "Simulated deposit stage must be 'confirming', 'reorged', or 'confirmed'.",
                )
            body["stage"] = stage
        resp = self.request_json(
            "POST",
            f"/v1/sandbox/payment-channels/{seg}/simulate-deposit",
            json_body=body,
        )
        return self._validate_deposit_item(resp)

    def simulate_sandbox_invoice_payment(
        self,
        invoice_id: str,
        *,
        stage: str,
    ) -> dict[str, Any]:
        try:
            seg = encode_path_segment(invoice_id, field_name="invoice_id")
        except ValueError as exc:
            raise _validation_error("invalid_invoice_id", "Invalid invoice_id.") from exc
        if not isinstance(stage, str) or stage not in _SANDBOX_INVOICE_STAGES:
            raise _validation_error(
                "invalid_stage",
                "Simulated invoice stage must be 'paid', 'overpaid', 'underpay', or 'cancel'.",
            )
        resp = self.request_json(
            "POST",
            f"/v1/sandbox/invoices/{seg}/simulate-payment",
            json_body={"stage": stage},
        )
        validated = self._validate_invoice_response(resp)
        if validated.get("is_test") is not True:
            raise _validation_error(
                "invalid_invoice_response",
                "Sandbox invoice simulation response must declare strict is_test=true.",
            )
        return validated

    def simulate_sandbox_withdrawal_completion(self, withdrawal_id: str) -> dict[str, Any]:
        try:
            seg = encode_path_segment(withdrawal_id, field_name="withdrawal_id")
        except ValueError as exc:
            raise _validation_error("invalid_withdrawal_id", "Invalid withdrawal_id.") from exc
        resp = self.request_json("POST", f"/v1/sandbox/withdrawals/{seg}/simulate-completion")
        return self._validate_withdrawal_response(resp)

    def simulate_sandbox_refund(self, refund_id: str, *, status: str) -> dict[str, Any]:
        try:
            seg = encode_path_segment(refund_id, field_name="refund_id")
        except ValueError as exc:
            raise _validation_error("invalid_refund_id", "Invalid refund_id.") from exc
        if not isinstance(status, str) or status not in _REFUND_SIMULATE_STATUSES:
            raise _validation_error("invalid_status", "Simulated refund status must be completed, failed, or cancelled.")
        resp = self.request_json(
            "POST",
            f"/v1/sandbox/refunds/{seg}/simulate",
            json_body={"status": status},
        )
        return self._validate_refund_response(resp)

    # ------------------------------------------------------------------
    # Shared Pagination Helper
    # ------------------------------------------------------------------

    def _paginate(
        self,
        fetch_page: Callable[..., dict[str, Any]],
        *,
        max_pages: int,
        filters: Mapping[str, Any],
    ) -> Iterator[dict[str, Any]]:
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not (1 <= max_pages <= MAX_ALLOWED_PAGES):
            raise _validation_error("invalid_max_pages", "max_pages must be between 1 and 1000.")
        params = dict(filters)
        seen_cursors: set[str] = set()
        if "cursor" in params and params["cursor"] is not None:
            seen_cursors.add(str(params["cursor"]))
        for _ in range(max_pages):
            page = fetch_page(**params)
            items = page.get("items") or []
            for item in items:
                yield item
            nxt = page.get("next_cursor")
            if not nxt:
                break
            if not isinstance(nxt, str) or nxt in seen_cursors:
                raise _validation_error("repeated_cursor", "Pagination returned a repeated next_cursor.")
            seen_cursors.add(nxt)
            params["cursor"] = nxt
