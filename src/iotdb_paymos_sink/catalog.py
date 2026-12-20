"""Canonical Paymos Merchant API v1 catalog, asset-network matrix, signed chain IDs,
TRON Base58Check validator, decimal amount validator, origin lock, and Hosted Checkout allowlist.

Zero-drift alignment with Paymos Merchant API v1:
- Single shared API host (``https://api.paymos.io``) for both Production and Sandbox
  (canonical ``http://127.0.0.1[:port]``, ``http://localhost[:port]``, and
  ``http://[::1][:port]`` permitted ONLY when strict ``bool`` ``allow_loopback_http is True``).
- Strict Hosted Checkout URL allowlist (``https://checkout.paymos.io/invoice/{id}``
  and ``https://pay.paymos.io/i/{id}``) with mandatory binding to ``expected_invoice_id``.
- 4 stablecoins (``USDT``, ``USDC``, ``USD1``, ``DAI``; 2 invoice decimals) kept strictly
  separate from gold-backed ``XAUT`` (``ERC20``-only, 6 invoice decimals — never labeled a stablecoin).
- 13 mainnet invoice deposit networks vs 11 withdrawal / Payment Channel networks
  (``NEAR`` and ``SUI`` are deposit-only).
- Signed non-EVM ``chain_id`` values (``TRC20 = 728126428``, ``SOL = -2``, ``TON = -239``,
  ``NEAR = -15``, ``SUI = -21``; ``TON_TESTNET = -3`` accepted ONLY when ``is_test=True``).
- 45 ISO 4217 fiat invoicing currencies with exact 0dp/2dp/3dp decimal places.
- 9 canonical wire ``InvoiceStatus`` values with monotonic transition enforcement
  (``cancelled`` strictly from ``awaiting_client``).
- 7 canonical wire ``WithdrawalStatus`` values (``created``, ``pending_review``, ``signed``,
  ``cancelling``, ``completed``, ``failed``, ``cancelled``).
- 18 canonical webhook event types with 1-to-1 ``event_type <-> data.status`` and ``is_final`` contracts.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, Overflow, localcontext
from enum import Enum
from types import MappingProxyType
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from ._version import __version__
from .redactor import (
    MAX_DECODE_PASSES,
    contains_anchored_secret_prefix,
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
)

__all__ = (
    "API_BASE_URL",
    "API_HOST",
    "ASSET_DEPOSIT_NETWORKS",
    "ASSET_WITHDRAWAL_NETWORKS",
    "AUTHORIZATION_HEADER",
    "AUTHORIZATION_SCHEME",
    "AUTHORIZATION_SCHEME_PREFIX",
    "CHECKOUT_HOSTS",
    "CHECKOUT_INVOICE_PREFIX",
    "CRYPTO_CURRENCIES",
    "CRYPTO_MINOR_UNITS",
    "DEFAULT_MAX_PAGES",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_MAX_WEBHOOK_BODY_BYTES",
    "DEFAULT_TIMEOUT_SECONDS",
    "DEFAULT_WEBHOOK_TOLERANCE_SECONDS",
    "DEPOSIT_NETWORKS",
    "DEPOSIT_ONLY_NETWORKS",
    "ERROR_CODES_DOCS_URL",
    "FEE_ON_REQUEST_MIN_PERCENT",
    "FEE_STANDARD_PERCENT",
    "FIAT_CURRENCIES",
    "FIAT_MINOR_UNITS",
    "GOLD_BACKED_ASSETS",
    "HTTP_ERROR_CATEGORIES",
    "HTTP_STATUS_TITLES",
    "INVOICE_ALLOWED_TRANSITIONS",
    "INVOICE_CREATE_ALLOWED_FIELDS",
    "INVOICE_LIST_ALLOWED_PARAMS",
    "INVOICE_STATUS_CATEGORIES",
    "INVOICE_STATUSES",
    "INVOICE_WEBHOOK_EVENTS",
    "LATE_PAYMENT_ALLOWED_STATUSES",
    "MAINNET_CHAIN_IDS",
    "MAX_LIST_UNIX_TIMESTAMP",
    "MAX_UNIX_TIMESTAMP",
    "MAX_URL_LENGTH",
    "MAX_WEBHOOK_TOLERANCE_SECONDS",
    "MIN_WEBHOOK_TOLERANCE_SECONDS",
    "NETWORK_CHAIN_IDS",
    "NETWORK_METADATA",
    "NON_EVM_NEGATIVE_CHAIN_IDS",
    "OPEN_INVOICE_STATUSES",
    "PACKAGE_VERSION",
    "PAY_INVOICE_PREFIX",
    "PAYMENT_CHANNEL_CREATE_ALLOWED_FIELDS",
    "PAYMENT_CHANNEL_DEPOSIT_LIST_ALLOWED_PARAMS",
    "PAYMENT_CHANNEL_DEPOSIT_STATUSES",
    "PAYMENT_CHANNEL_LIST_ALLOWED_PARAMS",
    "PAYMENT_CHANNEL_NETWORKS",
    "PAYMENT_CHANNEL_STATUSES",
    "PAYMENT_CHANNEL_WEBHOOK_EVENTS",
    "PROBLEM_CONTENT_TYPE",
    "PROBLEM_TYPE_PREFIX",
    "REFUND_CREATE_ALLOWED_FIELDS",
    "REFUND_LIST_ALLOWED_PARAMS",
    "REFUND_MODES",
    "REQUEST_TIMESTAMP_HEADER",
    "SETTLED_INVOICE_STATUSES",
    "STABLECOINS",
    "SUPPORTED_CURRENCIES",
    "SUPPORTED_CURRENCY_MINOR_UNITS",
    "TERMINAL_INVOICE_STATUSES",
    "TESTNET_CHAIN_IDS",
    "USER_AGENT",
    "WEBHOOK_EVENT_IS_FINAL",
    "WEBHOOK_EVENT_STATUS_MAP",
    "WEBHOOK_EVENTS",
    "WEBHOOK_SIGNATURE_HEADER",
    "WITHDRAWAL_COMMISSION_PERCENT",
    "WITHDRAWAL_CREATE_ALLOWED_FIELDS",
    "WITHDRAWAL_LIST_ALLOWED_PARAMS",
    "WITHDRAWAL_NETWORKS",
    "WITHDRAWAL_STATUSES",
    "WITHDRAWAL_WEBHOOK_EVENTS",
    "InvoiceStatus",
    "asset_kind",
    "build_hosted_checkout_url",
    "can_transition_invoice_status",
    "currency_minor_units",
    "encode_path_segment",
    "format_amount_for_currency",
    "format_minor_amount",
    "has_malformed_percent_escape",
    "http_error_category",
    "inspect_multi_pass_percent",
    "invoice_status_category",
    "is_asset_compatible_with_network",
    "is_crypto_currency",
    "is_deposit_network",
    "is_deposit_only_network",
    "is_fiat_currency",
    "is_gold_backed_asset",
    "is_invoice_status",
    "is_network_chain_id_compatible",
    "is_payment_channel_network",
    "is_reorg_rewind_transition",
    "is_settled_invoice_status",
    "is_stablecoin",
    "is_supported_currency",
    "is_terminal_invoice_status",
    "is_valid_chain_id",
    "is_valid_checkout_url",
    "is_valid_decimal_amount",
    "is_valid_non_negative_decimal_amount",
    "is_valid_tron_address",
    "is_webhook_event",
    "is_withdrawal_network",
    "network_chain_id",
    "normalize_strict_loopback_authority",
    "parse_rfc3339_utc",
    "parse_rfc3339_utc_ns",
    "rfc3986_encode",
    "validate_api_base_url",
    "validate_api_path",
    "validate_checkout_url",
    "validate_decimal_amount",
    "validate_invoice_id",
    "validate_payment_channel_deposit_id",
    "validate_payment_channel_id",
    "validate_payment_channel_network",
    "validate_prefixed_invoice_id",
    "validate_project_id",
    "validate_refund_id",
    "validate_resource_id",
    "validate_withdrawal_id",
    "validate_withdrawal_network",
)

PACKAGE_VERSION = __version__
USER_AGENT = f"iotdb-paymos-sink/{PACKAGE_VERSION}"

# Single canonical API host shared by BOTH Production (pk_live_*/rk_live_*) and
# Sandbox (pk_test_*/rk_test_*).
API_HOST = "api.paymos.io"
API_BASE_URL = f"https://{API_HOST}"

CHECKOUT_HOSTS: tuple[str, ...] = ("checkout.paymos.io", "pay.paymos.io")
CHECKOUT_INVOICE_PREFIX = "https://checkout.paymos.io/invoice/"
PAY_INVOICE_PREFIX = "https://pay.paymos.io/i/"

AUTHORIZATION_HEADER = "Authorization"
AUTHORIZATION_SCHEME = "HMAC-SHA256"
AUTHORIZATION_SCHEME_PREFIX = "HMAC-SHA256 "
REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp"
WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature"

PROBLEM_CONTENT_TYPE = "application/problem+json; charset=utf-8"
ERROR_CODES_DOCS_URL = "https://paymos.io/docs/errors/codes"
PROBLEM_TYPE_PREFIX = f"{ERROR_CODES_DOCS_URL}#"

DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_PAGES = 100
DEFAULT_MAX_RESPONSE_BYTES = 1_048_576  # 1 MiB
DEFAULT_MAX_WEBHOOK_BODY_BYTES = 1_048_576  # 1 MiB
DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300
MIN_WEBHOOK_TOLERANCE_SECONDS = 0
MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400
MAX_UNIX_TIMESTAMP = 999_999_999_999
MAX_LIST_UNIX_TIMESTAMP = 253_402_300_799  # 9999-12-31T23:59:59Z
MAX_URL_LENGTH = 2048

# Canonical fee constants (decimal strings to preserve exact precision).
FEE_STANDARD_PERCENT = "1.0"
FEE_ON_REQUEST_MIN_PERCENT = "0.3"
WITHDRAWAL_COMMISSION_PERCENT = "0"

REFUND_MODES: tuple[str, ...] = ("full", "overpayment")

INVOICE_CREATE_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "project_id",
        "amount",
        "currency",
        "external_order_id",
        "network",
        "customer_fee_percent",
        "client_id",
        "products",
    }
)
INVOICE_LIST_ALLOWED_PARAMS: frozenset[str] = frozenset(
    {
        "limit",
        "cursor",
        "project_id",
        "status",
        "external_order_id",
        "created_from",
        "created_to",
    }
)
PAYMENT_CHANNEL_CREATE_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {"project_id", "external_id"}
)
PAYMENT_CHANNEL_LIST_ALLOWED_PARAMS: frozenset[str] = frozenset(
    {"limit", "cursor", "project_id", "external_id", "status"}
)
PAYMENT_CHANNEL_DEPOSIT_LIST_ALLOWED_PARAMS: frozenset[str] = frozenset(
    {"limit", "cursor", "project_id", "payment_channel_id", "confirmed_from"}
)
WITHDRAWAL_CREATE_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {"destination_address", "network", "currency", "amount", "external_order_id"}
)
WITHDRAWAL_LIST_ALLOWED_PARAMS: frozenset[str] = frozenset(
    {"limit", "cursor", "status", "external_order_id", "created_from", "created_to"}
)
REFUND_CREATE_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {"invoice_id", "mode", "external_order_id"}
)
REFUND_LIST_ALLOWED_PARAMS: frozenset[str] = frozenset(
    {"limit", "cursor", "invoice_id", "status", "created_from", "created_to"}
)

# 4 supported stablecoins (2 invoice decimal places).
STABLECOINS: tuple[str, ...] = ("USDT", "USDC", "USD1", "DAI")

# 1 supported gold-backed asset (6 invoice decimal places; ERC20-only; NEVER a stablecoin).
GOLD_BACKED_ASSETS: tuple[str, ...] = ("XAUT",)

# All 5 supported crypto assets (4 stablecoins + 1 gold-backed asset).
CRYPTO_CURRENCIES: tuple[str, ...] = STABLECOINS + GOLD_BACKED_ASSETS

CRYPTO_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {
        "USDT": 2,
        "USDC": 2,
        "USD1": 2,
        "DAI": 2,
        "XAUT": 6,
    }
)

# Canonical 45 ISO 4217 fiat invoicing currencies mapped to exact minor units:
# - 4 zero-decimal currencies: JPY, KRW, VND, CLP
# - 2 three-decimal currencies: BHD, KWD
# - 39 two-decimal currencies
FIAT_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {
        # 0 decimals (4)
        "JPY": 0,
        "KRW": 0,
        "VND": 0,
        "CLP": 0,
        # 3 decimals (2)
        "BHD": 3,
        "KWD": 3,
        # 2 decimals (39)
        "USD": 2,
        "EUR": 2,
        "GBP": 2,
        "CHF": 2,
        "CAD": 2,
        "AUD": 2,
        "NZD": 2,
        "PLN": 2,
        "CZK": 2,
        "DKK": 2,
        "SEK": 2,
        "NOK": 2,
        "HUF": 2,
        "RUB": 2,
        "UAH": 2,
        "GEL": 2,
        "CNY": 2,
        "HKD": 2,
        "INR": 2,
        "IDR": 2,
        "MYR": 2,
        "PHP": 2,
        "THB": 2,
        "PKR": 2,
        "SGD": 2,
        "BRL": 2,
        "MXN": 2,
        "ARS": 2,
        "TRY": 2,
        "AED": 2,
        "ILS": 2,
        "NGN": 2,
        "ZAR": 2,
        "BDT": 2,
        "BMD": 2,
        "LKR": 2,
        "MMK": 2,
        "SAR": 2,
        "TWD": 2,
    }
)

FIAT_CURRENCIES: tuple[str, ...] = tuple(FIAT_MINOR_UNITS.keys())

SUPPORTED_CURRENCY_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {**FIAT_MINOR_UNITS, **CRYPTO_MINOR_UNITS}
)
SUPPORTED_CURRENCIES: tuple[str, ...] = FIAT_CURRENCIES + CRYPTO_CURRENCIES

# 13 mainnet invoice deposit networks.
DEPOSIT_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
    "PLASMA",
)

# 11 mainnet withdrawal and Payment Channel networks (NEAR and SUI are deposit-only).
WITHDRAWAL_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
)
PAYMENT_CHANNEL_NETWORKS: tuple[str, ...] = WITHDRAWAL_NETWORKS
DEPOSIT_ONLY_NETWORKS: tuple[str, ...] = ("NEAR", "SUI")

# Exact asset <-> network deposit compatibility matrix.
ASSET_DEPOSIT_NETWORKS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "USDT": frozenset(
            {
                "TRC20",
                "BEP20",
                "ERC20",
                "POLYGON",
                "ARBITRUM",
                "OPTIMISM",
                "TON",
                "AVAX",
                "SOL",
                "NEAR",
                "PLASMA",
            }
        ),
        "USDC": frozenset(
            {
                "ERC20",
                "BASE",
                "ARBITRUM",
                "OPTIMISM",
                "POLYGON",
                "BEP20",
                "AVAX",
                "SOL",
                "NEAR",
                "SUI",
            }
        ),
        "USD1": frozenset({"ERC20", "SOL"}),
        "DAI": frozenset({"ERC20"}),
        "XAUT": frozenset({"ERC20"}),
    }
)

# Exact asset <-> network withdrawal compatibility matrix (NEAR and SUI excluded).
ASSET_WITHDRAWAL_NETWORKS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        asset: frozenset(net for net in nets if net not in DEPOSIT_ONLY_NETWORKS)
        for asset, nets in ASSET_DEPOSIT_NETWORKS.items()
    }
)

# Exact signed mainnet chain_id values (signed 64-bit integers; negative for non-EVM chains).
MAINNET_CHAIN_IDS: Mapping[str, int] = MappingProxyType(
    {
        "TRC20": 728126428,
        "ERC20": 1,
        "BEP20": 56,
        "POLYGON": 137,
        "ARBITRUM": 42161,
        "OPTIMISM": 10,
        "BASE": 8453,
        "TON": -239,
        "AVAX": 43114,
        "SOL": -2,
        "NEAR": -15,
        "SUI": -21,
        "PLASMA": 9745,
    }
)

# Testnet chain_id values (accepted ONLY when is_test=True).
TESTNET_CHAIN_IDS: Mapping[str, int] = MappingProxyType(
    {
        "TON_TESTNET": -3,
        "BEP20_TESTNET": 97,
        "POLYGON_AMOY": 80002,
        "BASE_SEPOLIA": 84532,
        "ARBITRUM_SEPOLIA": 421614,
        "ERC20_SEPOLIA": 11155111,
        "OPTIMISM_SEPOLIA": 11155420,
        "TRC20_SHASTA": 2494104990,
        "TRC20_NILE": 3448148188,
    }
)

NETWORK_CHAIN_IDS: Mapping[str, int] = MappingProxyType(
    {**MAINNET_CHAIN_IDS, "TON_TESTNET": -3}
)

NON_EVM_NEGATIVE_CHAIN_IDS: Mapping[str, int] = MappingProxyType(
    {
        "TON": -239,
        "TON_TESTNET": -3,
        "SOL": -2,
        "NEAR": -15,
        "SUI": -21,
    }
)

_MAINNET_CHAIN_ID_SET: frozenset[int] = frozenset(MAINNET_CHAIN_IDS.values())
_TESTNET_CHAIN_ID_SET: frozenset[int] = frozenset(TESTNET_CHAIN_IDS.values())

_NETWORK_TESTNET_CHAIN_IDS: Mapping[str, frozenset[int]] = MappingProxyType(
    {
        "TRC20": frozenset({2494104990, 3448148188}),
        "ERC20": frozenset({11155111}),
        "BEP20": frozenset({97}),
        "POLYGON": frozenset({80002}),
        "ARBITRUM": frozenset({421614}),
        "OPTIMISM": frozenset({11155420}),
        "BASE": frozenset({84532}),
        "TON": frozenset({-3}),
        "AVAX": frozenset(),
        "SOL": frozenset(),
        "NEAR": frozenset(),
        "SUI": frozenset(),
        "PLASMA": frozenset(),
    }
)

NETWORK_METADATA: Mapping[str, Mapping[str, Any]] = MappingProxyType(
    {
        "TRC20": MappingProxyType({"display_name": "Tron", "address_group": "Tron", "withdrawal": True, "chain_id": 728126428}),
        "ERC20": MappingProxyType({"display_name": "Ethereum", "address_group": "EVM", "withdrawal": True, "chain_id": 1}),
        "BEP20": MappingProxyType({"display_name": "BNB Smart Chain", "address_group": "EVM", "withdrawal": True, "chain_id": 56}),
        "POLYGON": MappingProxyType({"display_name": "Polygon", "address_group": "EVM", "withdrawal": True, "chain_id": 137}),
        "ARBITRUM": MappingProxyType({"display_name": "Arbitrum", "address_group": "EVM", "withdrawal": True, "chain_id": 42161}),
        "OPTIMISM": MappingProxyType({"display_name": "Optimism", "address_group": "EVM", "withdrawal": True, "chain_id": 10}),
        "BASE": MappingProxyType({"display_name": "Base", "address_group": "EVM", "withdrawal": True, "chain_id": 8453}),
        "TON": MappingProxyType({"display_name": "TON", "address_group": "TON", "withdrawal": True, "chain_id": -239}),
        "AVAX": MappingProxyType({"display_name": "Avalanche", "address_group": "EVM", "withdrawal": True, "chain_id": 43114}),
        "SOL": MappingProxyType({"display_name": "Solana", "address_group": "Solana", "withdrawal": True, "chain_id": -2}),
        "NEAR": MappingProxyType({"display_name": "NEAR", "address_group": "NEAR", "withdrawal": False, "chain_id": -15}),
        "SUI": MappingProxyType({"display_name": "Sui", "address_group": "Sui", "withdrawal": False, "chain_id": -21}),
        "PLASMA": MappingProxyType({"display_name": "Plasma", "address_group": "EVM", "withdrawal": True, "chain_id": 9745}),
    }
)


class InvoiceStatus(str, Enum):
    """Canonical 9 Paymos invoice wire statuses."""

    AWAITING_CLIENT = "awaiting_client"
    AWAITING_PAYMENT = "awaiting_payment"
    CONFIRMING = "confirming"
    UNDERPAID_WAITING = "underpaid_waiting"
    PAID = "paid"
    PAID_OVER = "paid_over"
    UNDERPAID = "underpaid"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


INVOICE_STATUSES: tuple[str, ...] = tuple(item.value for item in InvoiceStatus)
OPEN_INVOICE_STATUSES: tuple[str, ...] = (
    "awaiting_client",
    "awaiting_payment",
    "confirming",
    "underpaid_waiting",
)
SETTLED_INVOICE_STATUSES: tuple[str, ...] = ("paid", "paid_over")
TERMINAL_INVOICE_STATUSES: tuple[str, ...] = (
    "paid",
    "paid_over",
    "underpaid",
    "expired",
    "cancelled",
)
LATE_PAYMENT_ALLOWED_STATUSES: tuple[str, ...] = ("expired", "underpaid")

INVOICE_STATUS_CATEGORIES: Mapping[str, str] = MappingProxyType(
    {
        "awaiting_client": "open",
        "awaiting_payment": "open",
        "confirming": "open",
        "underpaid_waiting": "open",
        "paid": "settled",
        "paid_over": "settled",
        "underpaid": "failed",
        "expired": "failed",
        "cancelled": "failed",
    }
)

# Canonical monotonic invoice transitions.
# - ``cancelled`` is strictly reachable ONLY from ``awaiting_client``.
# - ``confirming`` / ``underpaid_waiting`` may rewind to ``awaiting_payment`` on blockchain reorg
#   (the reconciler additionally requires a non-stale timestamp).
INVOICE_ALLOWED_TRANSITIONS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "awaiting_client": frozenset(
            {"awaiting_client", "awaiting_payment", "expired", "cancelled"}
        ),
        "awaiting_payment": frozenset(
            {
                "awaiting_payment",
                "confirming",
                "underpaid_waiting",
                "paid",
                "paid_over",
                "underpaid",
                "expired",
            }
        ),
        "confirming": frozenset(
            {
                "awaiting_payment",
                "confirming",
                "underpaid_waiting",
                "paid",
                "paid_over",
                "underpaid",
                "expired",
            }
        ),
        "underpaid_waiting": frozenset(
            {
                "awaiting_payment",
                "confirming",
                "underpaid_waiting",
                "paid",
                "paid_over",
                "underpaid",
                "expired",
            }
        ),
        "paid": frozenset({"paid"}),
        "paid_over": frozenset({"paid_over"}),
        "underpaid": frozenset({"underpaid"}),
        "expired": frozenset({"expired"}),
        "cancelled": frozenset({"cancelled"}),
    }
)

# Exact 7 canonical Paymos.Domain WithdrawalStatus wire values (NO synthetic "processing" status).
WITHDRAWAL_STATUSES: tuple[str, ...] = (
    "created",
    "pending_review",
    "signed",
    "cancelling",
    "completed",
    "failed",
    "cancelled",
)
PAYMENT_CHANNEL_STATUSES: tuple[str, ...] = ("active", "blocked", "provisioning")
PAYMENT_CHANNEL_DEPOSIT_STATUSES: tuple[str, ...] = ("confirming", "reorged", "confirmed")

INVOICE_WEBHOOK_EVENTS: tuple[str, ...] = (
    "invoice.awaiting_payment",
    "invoice.confirming",
    "invoice.underpaid_waiting",
    "invoice.paid",
    "invoice.paid_over",
    "invoice.underpaid",
    "invoice.expired",
    "invoice.cancelled",
    "invoice.paid_late",
)
WITHDRAWAL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "withdrawal.created",
    "withdrawal.processing",
    "withdrawal.completed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.completion_rewound",
)
PAYMENT_CHANNEL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "payment_channel.deposit.confirming",
    "payment_channel.deposit.reorged",
    "payment_channel.deposit.confirmed",
)
WEBHOOK_EVENTS: tuple[str, ...] = (
    INVOICE_WEBHOOK_EVENTS + WITHDRAWAL_WEBHOOK_EVENTS + PAYMENT_CHANNEL_WEBHOOK_EVENTS
)

# Exact 1-to-1 contract mapping each of the 18 canonical webhook event types to its permitted wire statuses.
# withdrawal.processing strictly accepts ONLY canonical pending_review|signed|cancelling (NOT "processing").
WEBHOOK_EVENT_STATUS_MAP: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "invoice.awaiting_payment": ("awaiting_payment",),
        "invoice.confirming": ("confirming",),
        "invoice.underpaid_waiting": ("underpaid_waiting",),
        "invoice.paid": ("paid",),
        "invoice.paid_over": ("paid_over",),
        "invoice.underpaid": ("underpaid",),
        "invoice.expired": ("expired",),
        "invoice.cancelled": ("cancelled",),
        "invoice.paid_late": ("expired", "underpaid"),
        "withdrawal.created": ("created",),
        "withdrawal.processing": ("pending_review", "signed", "cancelling"),
        "withdrawal.completed": ("completed",),
        "withdrawal.failed": ("failed",),
        "withdrawal.cancelled": ("cancelled",),
        "withdrawal.completion_rewound": ("signed",),
        "payment_channel.deposit.confirming": ("confirming",),
        "payment_channel.deposit.reorged": ("reorged",),
        "payment_channel.deposit.confirmed": ("confirmed",),
    }
)

WEBHOOK_EVENT_IS_FINAL: Mapping[str, bool] = MappingProxyType(
    {
        "invoice.awaiting_payment": False,
        "invoice.confirming": False,
        "invoice.underpaid_waiting": False,
        "invoice.paid": True,
        "invoice.paid_over": True,
        "invoice.underpaid": True,
        "invoice.expired": True,
        "invoice.cancelled": True,
        "invoice.paid_late": True,
        "withdrawal.created": False,
        "withdrawal.processing": False,
        "withdrawal.completion_rewound": False,
        "withdrawal.completed": True,
        "withdrawal.failed": True,
        "withdrawal.cancelled": True,
        "payment_channel.deposit.confirming": False,
        "payment_channel.deposit.reorged": False,
        "payment_channel.deposit.confirmed": True,
    }
)

HTTP_STATUS_TITLES: Mapping[int, str] = MappingProxyType(
    {
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not Found",
        405: "Method Not Allowed",
        408: "Request Timeout",
        409: "Conflict",
        410: "Gone",
        413: "Payload Too Large",
        415: "Unsupported Media Type",
        422: "Unprocessable Entity",
        429: "Too Many Requests",
        500: "Internal Server Error",
        502: "Bad Gateway",
        503: "Service Unavailable",
        504: "Gateway Timeout",
    }
)

HTTP_ERROR_CATEGORIES: Mapping[int, str] = MappingProxyType(
    {
        400: "validation",
        401: "authentication",
        403: "permission",
        404: "not_found",
        405: "method_not_allowed",
        408: "timeout",
        409: "conflict",
        410: "gone",
        413: "payload_too_large",
        415: "unsupported_media_type",
        422: "validation",
        429: "rate_limit",
        500: "server",
        502: "server",
        503: "unavailable",
        504: "server",
    }
)

_RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", re.ASCII)
_PREFIXED_INVOICE_ID_RE = re.compile(r"^inv_[A-Za-z0-9][A-Za-z0-9_-]{0,123}\Z", re.ASCII)
_POSITIVE_DECIMAL_RE = re.compile(r"^(?:0|[1-9][0-9]{0,29})(?:\.[0-9]{1,18})?\Z", re.ASCII)
_HEX2_RE = re.compile(r"^[0-9A-Fa-f]{2}\Z", re.ASCII)
_RFC3339_RE = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,9}))?([Zz]|[+-][0-9]{2}:[0-9]{2})\Z",
    re.ASCII,
)
_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_INDEX: Mapping[str, int] = MappingProxyType(
    {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}
)
_DEPOSIT_NETWORK_SET = frozenset(DEPOSIT_NETWORKS)
_WITHDRAWAL_NETWORK_SET = frozenset(WITHDRAWAL_NETWORKS)
_DEPOSIT_ONLY_NETWORK_SET = frozenset(DEPOSIT_ONLY_NETWORKS)
_STABLECOIN_SET = frozenset(STABLECOINS)
_GOLD_BACKED_SET = frozenset(GOLD_BACKED_ASSETS)
_CRYPTO_SET = frozenset(CRYPTO_CURRENCIES)
_FIAT_SET = frozenset(FIAT_CURRENCIES)
_INVOICE_STATUS_SET = frozenset(INVOICE_STATUSES)
_TERMINAL_INVOICE_STATUS_SET = frozenset(TERMINAL_INVOICE_STATUSES)
_SETTLED_INVOICE_STATUS_SET = frozenset(SETTLED_INVOICE_STATUSES)
_WEBHOOK_EVENT_SET = frozenset(WEBHOOK_EVENTS)


def is_stablecoin(currency: str) -> bool:
    return isinstance(currency, str) and currency in _STABLECOIN_SET


def is_gold_backed_asset(currency: str) -> bool:
    return isinstance(currency, str) and currency in _GOLD_BACKED_SET


def is_crypto_currency(currency: str) -> bool:
    return isinstance(currency, str) and currency in _CRYPTO_SET


def is_fiat_currency(currency: str) -> bool:
    return isinstance(currency, str) and currency in _FIAT_SET


def is_supported_currency(currency: str) -> bool:
    return isinstance(currency, str) and currency in SUPPORTED_CURRENCY_MINOR_UNITS


def asset_kind(currency: str) -> str:
    """Return ``'stablecoin'``, ``'gold_backed'``, ``'fiat'``, or raise ``ValueError``."""
    if is_stablecoin(currency):
        return "stablecoin"
    if is_gold_backed_asset(currency):
        return "gold_backed"
    if is_fiat_currency(currency):
        return "fiat"
    raise ValueError(f"Unsupported Paymos currency: {redact_secrets(str(currency))!r}")


def currency_minor_units(currency: str) -> int:
    if not isinstance(currency, str) or currency not in SUPPORTED_CURRENCY_MINOR_UNITS:
        raise ValueError(f"Unsupported Paymos currency: {redact_secrets(str(currency))!r}")
    return SUPPORTED_CURRENCY_MINOR_UNITS[currency]


def is_deposit_network(network: str) -> bool:
    return isinstance(network, str) and network in _DEPOSIT_NETWORK_SET


def is_withdrawal_network(network: str) -> bool:
    return isinstance(network, str) and network in _WITHDRAWAL_NETWORK_SET


def is_payment_channel_network(network: str) -> bool:
    return isinstance(network, str) and network in _WITHDRAWAL_NETWORK_SET


def is_deposit_only_network(network: str) -> bool:
    return isinstance(network, str) and network in _DEPOSIT_ONLY_NETWORK_SET


def is_asset_compatible_with_network(
    currency: str,
    network: str,
    *,
    for_withdrawal: bool = False,
) -> bool:
    """Return ``True`` iff ``currency`` is supported on ``network`` for deposits or withdrawals."""
    if not isinstance(currency, str) or not isinstance(network, str):
        return False
    matrix = ASSET_WITHDRAWAL_NETWORKS if for_withdrawal else ASSET_DEPOSIT_NETWORKS
    allowed = matrix.get(currency)
    return allowed is not None and network in allowed


def network_chain_id(network: str) -> int:
    if not isinstance(network, str) or network not in NETWORK_CHAIN_IDS:
        raise ValueError(f"Unsupported Paymos network: {redact_secrets(str(network))!r}")
    return NETWORK_CHAIN_IDS[network]


def is_valid_chain_id(value: object, *, is_test: bool = False) -> bool:
    """Return ``True`` iff ``value`` is a canonical Paymos ``chain_id`` for the environment.

    Strict ``int`` only (rejects ``bool``, ``float``, ``str`` such as ``"-3"``).
    Testnet chain IDs such as ``TON_TESTNET = -3`` are strictly rejected whenever ``is_test=False``.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    if value in _MAINNET_CHAIN_ID_SET:
        return True
    if is_test and value in _TESTNET_CHAIN_ID_SET:
        return True
    return False


def is_network_chain_id_compatible(
    network: str,
    chain_id: object,
    *,
    is_test: bool = False,
) -> bool:
    """Return ``True`` iff ``chain_id`` belongs to ``network`` for the given environment."""
    if not isinstance(network, str) or network not in MAINNET_CHAIN_IDS:
        return False
    if isinstance(chain_id, bool) or not isinstance(chain_id, int):
        return False
    if chain_id == MAINNET_CHAIN_IDS[network]:
        return True
    if is_test and chain_id in _NETWORK_TESTNET_CHAIN_IDS.get(network, frozenset()):
        return True
    return False


def is_valid_tron_address(address: str) -> bool:
    """Validate a TRON Base58Check address (``T`` + 33 Base58 chars, 25 decoded bytes,
    version byte ``0x41``, and double-SHA-256 checksum).
    """
    if not isinstance(address, str) or len(address) != 34 or not address.startswith("T"):
        return False
    num = 0
    for ch in address:
        digit = _BASE58_INDEX.get(ch)
        if digit is None:
            return False
        num = num * 58 + digit
    try:
        raw = num.to_bytes(25, "big")
    except OverflowError:
        return False
    if raw[0] != 0x41:
        return False
    payload, checksum = raw[:21], raw[21:]
    digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()
    return digest[:4] == checksum


def is_invoice_status(status: str) -> bool:
    return isinstance(status, str) and status in _INVOICE_STATUS_SET


def is_terminal_invoice_status(status: str) -> bool:
    return isinstance(status, str) and status in _TERMINAL_INVOICE_STATUS_SET


def is_settled_invoice_status(status: str) -> bool:
    return isinstance(status, str) and status in _SETTLED_INVOICE_STATUS_SET


def invoice_status_category(status: str) -> str:
    if not isinstance(status, str) or status not in INVOICE_STATUS_CATEGORIES:
        raise ValueError(f"Unsupported Paymos invoice status: {redact_secrets(str(status))!r}")
    return INVOICE_STATUS_CATEGORIES[status]


def can_transition_invoice_status(current: str, target: str) -> bool:
    """Return ``True`` iff Paymos allows transitioning ``current -> target``."""
    allowed = INVOICE_ALLOWED_TRANSITIONS.get(current)
    return allowed is not None and target in allowed


def is_reorg_rewind_transition(current: str, target: str) -> bool:
    """Return ``True`` for the only legal open-state reorg rewind transitions."""
    return current in ("confirming", "underpaid_waiting") and target == "awaiting_payment"


def is_webhook_event(event_type: str) -> bool:
    return isinstance(event_type, str) and event_type in _WEBHOOK_EVENT_SET


def http_error_category(status_code: int) -> str:
    if isinstance(status_code, bool) or not isinstance(status_code, int):
        return "unknown"
    if status_code in HTTP_ERROR_CATEGORIES:
        return HTTP_ERROR_CATEGORIES[status_code]
    if 500 <= status_code <= 599:
        return "server"
    if 400 <= status_code <= 499:
        return "client"
    return "unknown"


def is_valid_decimal_amount(value: object) -> bool:
    """Return ``True`` iff ``value`` is a strict positive canonical decimal string (no floats)."""
    if not isinstance(value, str) or not _POSITIVE_DECIMAL_RE.fullmatch(value):
        return False
    try:
        with localcontext() as ctx:
            ctx.prec = 50
            dec = Decimal(value)
    except (InvalidOperation, Overflow):
        return False
    return dec.is_finite() and dec > 0


def is_valid_non_negative_decimal_amount(value: object) -> bool:
    """Return ``True`` iff ``value`` is a strict non-negative canonical decimal string (no floats)."""
    if not isinstance(value, str) or not _POSITIVE_DECIMAL_RE.fullmatch(value):
        return False
    try:
        with localcontext() as ctx:
            ctx.prec = 50
            dec = Decimal(value)
    except (InvalidOperation, Overflow):
        return False
    return dec.is_finite() and dec >= 0


def validate_decimal_amount(
    amount: object,
    currency: str,
    *,
    allow_zero: bool = False,
) -> str:
    """Validate an exact decimal string amount against ``currency``'s canonical decimal scale."""
    if not isinstance(currency, str) or currency not in SUPPORTED_CURRENCY_MINOR_UNITS:
        raise ValueError("Unsupported Paymos currency.")
    if not isinstance(amount, str) or not _POSITIVE_DECIMAL_RE.fullmatch(amount):
        raise ValueError("Amount must be a canonical decimal string (never a JSON float).")
    max_dp = SUPPORTED_CURRENCY_MINOR_UNITS[currency]
    if "." in amount:
        _, frac = amount.split(".", 1)
        if len(frac) > max_dp:
            raise ValueError(
                f"Amount exceeds {max_dp} allowed decimal place(s) for {currency}."
            )
    try:
        with localcontext() as ctx:
            ctx.prec = 50
            dec = Decimal(amount)
    except (InvalidOperation, Overflow) as exc:
        raise ValueError("Amount is not a valid finite decimal.") from exc
    if not dec.is_finite():
        raise ValueError("Amount must be finite.")
    if allow_zero:
        if dec < 0:
            raise ValueError("Amount must be non-negative.")
    elif dec <= 0:
        raise ValueError("Amount must be strictly positive.")
    return amount


def format_minor_amount(minor_units: int, currency: str) -> str:
    """Format an integer minor-unit amount as a canonical Paymos decimal string."""
    if isinstance(minor_units, bool) or not isinstance(minor_units, int):
        raise ValueError("minor_units must be a strict int.")
    if minor_units < 0:
        raise ValueError("minor_units must be non-negative.")
    decimals = currency_minor_units(currency)
    if decimals == 0:
        return str(minor_units)
    divisor = 10**decimals
    whole, frac = divmod(minor_units, divisor)
    return f"{whole}.{frac:0{decimals}d}"


def format_amount_for_currency(amount: str | Decimal, currency: str) -> str:
    """Format an exact decimal string or ``Decimal`` to ``currency``'s canonical decimal scale."""
    if isinstance(amount, (float, bool, int)):
        raise TypeError("Amount must be a decimal string or Decimal, never float/int/bool.")
    decimals = currency_minor_units(currency)
    if isinstance(amount, str):
        validate_decimal_amount(amount, currency, allow_zero=True)
        raw = amount
    elif isinstance(amount, Decimal):
        if not amount.is_finite() or amount < 0:
            raise ValueError("Decimal amount must be finite and non-negative.")
        raw = format(amount, "f")
    else:
        raise TypeError("Amount must be a decimal string or Decimal.")
    with localcontext() as ctx:
        ctx.prec = 50
        dec = Decimal(raw)
        quant = Decimal(1) if decimals == 0 else Decimal(f"1e-{decimals}")
        if dec != dec.quantize(quant):
            raise ValueError(
                f"Amount exceeds {decimals} allowed decimal place(s) for {currency}."
            )
        return format(dec.quantize(quant), "f")


def rfc3986_encode(value: str) -> str:
    """Percent-encode a string using RFC 3986 unreserved characters only (uppercase hex)."""
    if not isinstance(value, str):
        raise TypeError("Value must be str.")
    if contains_lone_surrogate(value):
        raise ValueError("Value must not contain lone UTF-16 surrogates.")
    return quote(value, safe="-_.~", encoding="utf-8", errors="strict")


def has_malformed_percent_escape(value: str) -> bool:
    """Return ``True`` if ``value`` contains a truncated or non-hex ``%XX`` escape."""
    i = 0
    n = len(value)
    while i < n:
        if value[i] == "%":
            if i + 2 >= n or _HEX2_RE.fullmatch(value[i + 1 : i + 3]) is None:
                return True
            i += 3
        else:
            i += 1
    return False


def inspect_multi_pass_percent(value: str) -> tuple[str, bool]:
    """Decode percent-encoding up to ``MAX_DECODE_PASSES`` passes; fail-closed if depth exceeded or malformed."""
    current = value
    for step in range(MAX_DECODE_PASSES):
        if "%" not in current:
            return current, False
        if has_malformed_percent_escape(current):
            return current, True
        nxt = unquote(current, encoding="utf-8", errors="replace")
        if nxt == current:
            return current, False
        current = nxt
        if step == MAX_DECODE_PASSES - 1 and "%" in current:
            if has_malformed_percent_escape(current) or unquote(current) != current:
                return current, True
    return current, False


def validate_resource_id(
    value: object,
    *,
    field_name: str = "id",
    required_prefix: str | None = None,
) -> str:
    """Validate a Paymos resource identifier (no path traversal, controls, percent-encoding, or secrets)."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field_name} is required.")
    if contains_control_char(value) or contains_lone_surrogate(value):
        raise ValueError(f"{field_name} contains disallowed control characters.")
    if not _RESOURCE_ID_RE.fullmatch(value):
        raise ValueError(f"{field_name} contains disallowed characters.")
    if value in (".", "..") or ".." in value or "/" in value or "\\" in value or "%" in value:
        raise ValueError(f"{field_name} must not contain traversal or percent-encoded characters.")
    if contains_anchored_secret_prefix(value) or redact_secrets(value) != value:
        raise ValueError(f"{field_name} must not contain credential or secret material.")
    if required_prefix is not None and not value.startswith(required_prefix):
        raise ValueError(f"{field_name} must start with {required_prefix!r}.")
    return value


def validate_invoice_id(value: object) -> str:
    return validate_resource_id(value, field_name="invoice_id")


def validate_prefixed_invoice_id(value: object) -> str:
    validated = validate_resource_id(value, field_name="invoice_id", required_prefix="inv_")
    if not _PREFIXED_INVOICE_ID_RE.fullmatch(validated):
        raise ValueError("invoice_id must match inv_<alnum>.")
    return validated


def validate_project_id(value: object) -> str:
    return validate_resource_id(value, field_name="project_id")


def validate_payment_channel_id(value: object) -> str:
    return validate_resource_id(value, field_name="payment_channel_id")


def validate_payment_channel_deposit_id(value: object) -> str:
    return validate_resource_id(value, field_name="deposit_id")


def validate_withdrawal_id(value: object) -> str:
    return validate_resource_id(value, field_name="withdrawal_id")


def validate_refund_id(value: object) -> str:
    return validate_resource_id(value, field_name="refund_id")


def validate_withdrawal_network(network: object) -> str:
    if not isinstance(network, str) or network not in _WITHDRAWAL_NETWORK_SET:
        raise ValueError("Unsupported Paymos withdrawal network.")
    return network


def validate_payment_channel_network(network: object) -> str:
    if not isinstance(network, str) or network not in _WITHDRAWAL_NETWORK_SET:
        raise ValueError("Unsupported Paymos Payment Channel network.")
    return network


def encode_path_segment(value: str, *, field_name: str = "id") -> str:
    validated = validate_resource_id(value, field_name=field_name)
    return rfc3986_encode(validated)


def build_hosted_checkout_url(invoice_id: str, *, short: bool = False) -> str:
    """Build a canonical Paymos Hosted Checkout URL for ``invoice_id``."""
    valid_id = validate_invoice_id(invoice_id)
    prefix = PAY_INVOICE_PREFIX if short else CHECKOUT_INVOICE_PREFIX
    return f"{prefix}{valid_id}"


def validate_checkout_url(
    url: object,
    *,
    expected_invoice_id: str | None = None,
) -> str:
    """Strictly validate a Paymos Hosted Checkout URL against the canonical allowlist.

    Permitted forms ONLY:
    - ``https://checkout.paymos.io/invoice/{invoice_id}``
    - ``https://pay.paymos.io/i/{invoice_id}``

    Rejects ``javascript:``, ``data:``, scheme-relative ``//``, backslash ``/\\``, userinfo,
    non-default ports, query strings, fragments, trailing slashes, control characters,
    whitespace, HTML attribute characters, percent-encoded path segments, and any mismatch
    with ``expected_invoice_id``.
    """
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        raise ValueError("Invalid Paymos checkout URL.")
    if (
        contains_control_char(url)
        or contains_lone_surrogate(url)
        or any(ch.isspace() for ch in url)
        or "\\" in url
        or "%" in url
        or "@" in url
        or "?" in url
        or "#" in url
        or any(ch in url for ch in ('"', "'", "<", ">", "`"))
    ):
        raise ValueError("Checkout URL contains disallowed characters.")
    if not url.startswith("https://"):
        raise ValueError("Checkout URL must use https://.")
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.username is not None or parsed.password is not None:
        raise ValueError("Checkout URL must use https:// without userinfo.")
    if parsed.port is not None:
        raise ValueError("Checkout URL must not specify an explicit port.")
    host = (parsed.hostname or "").lower()
    if parsed.netloc != host:
        raise ValueError("Checkout URL authority must be a canonical lowercase hostname.")
    if host == "checkout.paymos.io":
        if not parsed.path.startswith("/invoice/"):
            raise ValueError("checkout.paymos.io URL must use /invoice/{id}.")
        invoice_part = parsed.path[len("/invoice/") :]
    elif host == "pay.paymos.io":
        if not parsed.path.startswith("/i/"):
            raise ValueError("pay.paymos.io URL must use /i/{id}.")
        invoice_part = parsed.path[len("/i/") :]
    else:
        raise ValueError("Checkout URL host is not on the Paymos allowlist.")
    if not invoice_part or "/" in invoice_part:
        raise ValueError("Checkout URL path must contain a single invoice_id segment.")
    valid_id = validate_invoice_id(invoice_part)
    if expected_invoice_id is not None:
        expected_valid = validate_invoice_id(expected_invoice_id)
        if valid_id != expected_valid:
            raise ValueError("Checkout URL invoice_id does not match expected invoice_id.")
    return url


def is_valid_checkout_url(
    url: object,
    *,
    expected_invoice_id: str | None = None,
) -> bool:
    try:
        validate_checkout_url(url, expected_invoice_id=expected_invoice_id)
    except ValueError:
        return False
    return True


def normalize_strict_loopback_authority(netloc: str) -> tuple[str, int | None]:
    """Validate and normalize a strict loopback authority (``127.0.0.1``, ``localhost``, ``[::1]``)."""
    if (
        not isinstance(netloc, str)
        or not netloc
        or "@" in netloc
        or "\\" in netloc
        or "%" in netloc
        or any(ch.isspace() for ch in netloc)
        or contains_control_char(netloc)
    ):
        raise ValueError("Invalid loopback authority.")
    if netloc.startswith("["):
        end_bracket = netloc.find("]")
        if end_bracket == -1:
            raise ValueError("Malformed IPv6 authority.")
        host_inner = netloc[1:end_bracket]
        if host_inner != "::1":
            raise ValueError("Only canonical [::1] IPv6 loopback is permitted.")
        rest = netloc[end_bracket + 1 :]
        port: int | None = None
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                raise ValueError("Invalid loopback port.")
            port_str = rest[1:]
            if len(port_str) > 5 or (len(port_str) > 1 and port_str.startswith("0")):
                raise ValueError("Invalid loopback port.")
            port = int(port_str)
            if not (1 <= port <= 65535):
                raise ValueError("Port out of range.")
        return "::1", port
    if ":" in netloc:
        host_part, port_str = netloc.split(":", 1)
        if ":" in port_str or not port_str.isdigit():
            raise ValueError("Invalid loopback port.")
        if len(port_str) > 5 or (len(port_str) > 1 and port_str.startswith("0")):
            raise ValueError("Invalid loopback port.")
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError("Port out of range.")
    else:
        host_part = netloc
        port = None
    host_lower = host_part.lower()
    if host_lower not in ("127.0.0.1", "localhost"):
        raise ValueError("Only 127.0.0.1, localhost, or [::1] loopback hosts are permitted.")
    return host_lower, port


def validate_api_base_url(
    base_url: object,
    *,
    allow_loopback_http: bool = False,
) -> str:
    """Validate and normalize a Paymos Merchant API origin.

    Only ``https://api.paymos.io`` is permitted unless strict ``bool``
    ``allow_loopback_http is True``, in which case canonical loopback HTTP/HTTPS
    (``127.0.0.1``, ``localhost``, ``[::1]``) is also permitted for local testing.
    """
    if not isinstance(allow_loopback_http, bool):
        raise ValueError("allow_loopback_http must be a strict bool.")
    if not isinstance(base_url, str) or not base_url or len(base_url) > MAX_URL_LENGTH:
        raise ValueError("Invalid API base URL.")
    if (
        contains_control_char(base_url)
        or contains_lone_surrogate(base_url)
        or any(ch.isspace() for ch in base_url)
        or "\\" in base_url
        or "%" in base_url
    ):
        raise ValueError("API base URL contains disallowed characters.")
    cleaned = base_url.rstrip("/")
    parsed = urlsplit(cleaned)
    if parsed.query or parsed.fragment or parsed.path or parsed.username or parsed.password:
        raise ValueError("API base URL must be a bare origin without path, query, fragment, or userinfo.")
    scheme = parsed.scheme.lower()
    if scheme == "https" and parsed.netloc.lower() == API_HOST:
        return API_BASE_URL
    if allow_loopback_http and scheme in ("http", "https"):
        host, port = normalize_strict_loopback_authority(parsed.netloc)
        host_fmt = f"[{host}]" if host == "::1" else host
        return f"{scheme}://{host_fmt}:{port}" if port is not None else f"{scheme}://{host_fmt}"
    raise ValueError(
        "Untrusted Paymos API origin. Only https://api.paymos.io is permitted "
        "(loopback requires allow_loopback_http=True)."
    )


def validate_api_path(path: object) -> str:
    """Validate a relative Paymos Merchant API v1 path (must start with ``/v1/``)."""
    if not isinstance(path, str) or not path or len(path) > MAX_URL_LENGTH:
        raise ValueError("API path is required.")
    if (
        contains_control_char(path)
        or contains_lone_surrogate(path)
        or any(ch.isspace() for ch in path)
        or "\\" in path
        or "?" in path
        or "#" in path
        or ";" in path
        or "//" in path
    ):
        raise ValueError("API path contains disallowed characters.")
    if not path.startswith("/v1/"):
        raise ValueError("API path must start with /v1/.")
    decoded, depth_exceeded = inspect_multi_pass_percent(path)
    if (
        depth_exceeded
        or "\\" in decoded
        or "//" in decoded
        or "?" in decoded
        or "#" in decoded
        or ";" in decoded
    ):
        raise ValueError("API path contains disallowed encoded traversal or delimiters.")
    if contains_control_char(decoded):
        raise ValueError("API path contains encoded control characters.")
    if contains_anchored_secret_prefix(decoded) or redact_secrets(decoded) != decoded:
        raise ValueError("API path must not contain credential or secret material.")
    for seg in decoded.split("/")[1:]:
        if not seg or seg in (".", ".."):
            raise ValueError("API path must not contain empty or dot traversal segments.")
    return path


def parse_rfc3339_utc_ns(value: object, *, field_name: str = "timestamp") -> tuple[int, int]:
    """Parse a strict RFC 3339 timestamp with explicit timezone offset into ``(utc_epoch_seconds, subsec_nanos)``.

    Enforces Gregorian calendar validity (e.g., rejects ``2026-02-29`` and ``2026-04-31``)
    and preserves full 9-digit sub-second nanosecond precision for strict range comparisons.
    """
    if not isinstance(value, str) or not value or len(value) > 64:
        raise ValueError(f"{field_name} must be an RFC 3339 timestamp string.")
    if contains_control_char(value) or contains_lone_surrogate(value):
        raise ValueError(f"{field_name} contains disallowed characters.")
    m = _RFC3339_RE.fullmatch(value)
    if m is None:
        raise ValueError(f"{field_name} must be a valid RFC 3339 timestamp with timezone.")
    year, month, day, hour, minute, second = (int(m.group(k)) for k in range(1, 7))
    frac = m.group(7) or ""
    tz_part = m.group(8)
    nanos = int((frac + "000000000")[:9]) if frac else 0
    if tz_part in ("Z", "z"):
        tz = timezone.utc
    else:
        sign = 1 if tz_part[0] == "+" else -1
        tz_h = int(tz_part[1:3])
        tz_m = int(tz_part[4:6])
        if tz_h > 23 or tz_m > 59:
            raise ValueError(f"{field_name} has an invalid timezone offset.")
        tz = timezone(timedelta(seconds=sign * (tz_h * 3600 + tz_m * 60)))
    try:
        dt = datetime(year, month, day, hour, minute, second, 0, tzinfo=tz)
    except ValueError as exc:
        raise ValueError(f"{field_name} is not a valid calendar timestamp.") from exc
    utc_dt = dt.astimezone(timezone.utc)
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    delta = utc_dt - epoch
    whole_seconds = delta.days * 86_400 + delta.seconds
    return whole_seconds, nanos


def parse_rfc3339_utc(value: object, *, field_name: str = "timestamp") -> datetime:
    """Parse a strict RFC 3339 timestamp with explicit timezone offset and return UTC ``datetime``."""
    whole_seconds, nanos = parse_rfc3339_utc_ns(value, field_name=field_name)
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    return epoch + timedelta(seconds=whole_seconds, microseconds=nanos // 1000)
