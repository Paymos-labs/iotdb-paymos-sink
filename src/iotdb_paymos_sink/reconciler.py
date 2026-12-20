"""Monotonic 9-state Paymos invoice reconciler and strict state sanitizer.

Invariants enforced:
- 9 canonical lowercase wire ``InvoiceStatus`` values:
  ``awaiting_client``, ``awaiting_payment``, ``confirming``, ``underpaid_waiting``,
  ``paid``, ``paid_over``, ``underpaid``, ``expired``, ``cancelled``.
- ``cancelled`` is strictly reachable ONLY from ``awaiting_client`` (never from
  ``awaiting_payment``, ``confirming``, ``underpaid_waiting``, or any terminal state).
- Blockchain reorg rewinds (``confirming -> awaiting_payment`` and
  ``underpaid_waiting -> awaiting_payment``) are permitted ONLY when incoming carries
  a valid non-stale timestamp (``incoming_ts >= existing_high_water``).
- Stale (``incoming_ts < existing_high_water``) and untimestamped incoming updates
  against timestamped existing state are rejected on ALL non-terminal and same-terminal
  transitions (including ``invoice.paid_late``).
- ``invoice.paid_late`` requires strict ``is_final is True``, terminal status in
  ``("expired", "underpaid")``, ``(paid_late_at or occurred_at) >= expires_at``,
  immutable ``expires_at``, write-once ``paid_late_at``, AND always validates ``order``
  and ``payment`` (currencies, atomic money pairs, network compatibility, strict int
  ``chain_id``, coupled ``(network, chain_id)``, Hosted Checkout URLs) even when
  ``existing`` state is already present.
- Incoming Paymos widget webhooks (``order.external_id="wgt_..."``) are allowed while
  blocking credential smuggling (e.g. ``wgt_foo%20sk_live_...``).
- Atomic same-domain ``(amount, currency)`` pairs for ``order_money`` and
  ``payment_expected`` / ``payment_received`` — NEVER cross-attributes fiat
  ``order.currency`` onto crypto ``payment.expected`` / ``payment.received`` or vice versa.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import threading
from typing import Any

from .catalog import (
    LATE_PAYMENT_ALLOWED_STATUSES,
    MAX_UNIX_TIMESTAMP,
    WEBHOOK_EVENT_STATUS_MAP,
    can_transition_invoice_status,
    is_asset_compatible_with_network,
    is_crypto_currency,
    is_deposit_network,
    is_invoice_status,
    is_network_chain_id_compatible,
    is_reorg_rewind_transition,
    is_supported_currency,
    is_terminal_invoice_status,
    is_valid_chain_id,
    is_valid_non_negative_decimal_amount,
    validate_checkout_url,
    validate_decimal_amount,
    validate_invoice_id,
    validate_resource_id,
)
from .redactor import (
    contains_control_char,
    contains_lone_surrogate,
    contains_non_widget_secret_prefix,
    is_clean_allowing_widget_token,
)

__all__ = (
    "MoneyAmount",
    "PaymosInvoiceReconciler",
    "PaymosInvoiceState",
    "ReconcileResult",
    "format_partition_key",
    "invoice_state_from_webhook_event",
    "parse_partition_key",
    "reconcile_invoice_state",
    "reconcile_invoice_webhook",
    "sanitize_invoice_state",
)


@dataclass(frozen=True)
class MoneyAmount:
    """Atomic same-domain ``(amount, currency)`` decimal string pair.

    Fiat currencies enforce exact ISO minor units (0/2/3dp); crypto assets accept
    canonical non-negative decimal strings up to 18 decimal places (invoice creation
    ``order`` fields separately enforce ``CRYPTO_MINOR_UNITS``).
    """

    amount: str
    currency: str

    def __post_init__(self) -> None:
        if not isinstance(self.currency, str) or not is_supported_currency(self.currency):
            raise ValueError("Unsupported Paymos currency.")
        if is_crypto_currency(self.currency):
            if not is_valid_non_negative_decimal_amount(self.amount):
                raise ValueError(
                    "Crypto amount must be a canonical non-negative decimal string (up to 18dp, never float)."
                )
        else:
            validate_decimal_amount(self.amount, self.currency, allow_zero=True)


@dataclass(frozen=True)
class PaymosInvoiceState:
    """Sanitized canonical Paymos invoice state snapshot."""

    invoice_id: str
    status: str
    is_final: bool
    is_test: bool | None = None
    project_id: str | None = None
    external_order_id: str | None = None
    payment_url: str | None = None
    order_money: MoneyAmount | None = None
    payment_expected: MoneyAmount | None = None
    payment_received: MoneyAmount | None = None
    payment_fee: MoneyAmount | None = None
    payment_net: MoneyAmount | None = None
    payment_network: str | None = None
    chain_id: int | None = None
    created_at: int | None = None
    updated_at: int | None = None
    expires_at: int | None = None
    paid_late: bool = False
    paid_late_at: int | None = None
    last_event_id: str | None = None
    last_event_type: str | None = None
    last_occurred_at: int | None = None

    @property
    def payment_paid(self) -> MoneyAmount | None:
        """Mirrored alias of ``payment_received`` (Paymos ``payment.paid`` / ``payment.received``)."""
        return self.payment_received

    @property
    def high_water_timestamp(self) -> int | None:
        candidates = [
            ts
            for ts in (self.last_occurred_at, self.updated_at, self.paid_late_at)
            if ts is not None
        ]
        return max(candidates) if candidates else None


@dataclass(frozen=True)
class ReconcileResult:
    """Outcome of monotonic invoice reconciliation."""

    applied: bool
    state: PaymosInvoiceState
    reason: str
    reorg_rewound: bool = False


def _validate_opt_unix_ts(value: object, field_name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > MAX_UNIX_TIMESTAMP:
        raise ValueError(f"{field_name} must be a Unix epoch integer.")
    return value


def _validate_external_order_id(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value or len(value) > 256:
        raise ValueError("external_order_id must be a non-empty string up to 256 chars.")
    if contains_control_char(value) or contains_lone_surrogate(value):
        raise ValueError("external_order_id contains disallowed control characters.")
    if contains_non_widget_secret_prefix(value) or not is_clean_allowing_widget_token(value):
        raise ValueError("external_order_id must not contain credentials or secrets.")
    return value


def _extract_atomic_money(
    amount: object,
    currency: object,
    *,
    field_prefix: str,
    require_crypto: bool = False,
    enforce_invoice_scale: bool = False,
) -> MoneyAmount | None:
    if amount is None and currency is None:
        return None
    if amount is None or currency is None:
        raise ValueError(
            f"{field_prefix} requires both amount and currency atomically (never cross-domain)."
        )
    if not isinstance(currency, str) or not is_supported_currency(currency):
        raise ValueError(f"{field_prefix}.currency is not a supported Paymos currency.")
    if require_crypto and not is_crypto_currency(currency):
        raise ValueError(f"{field_prefix}.currency must be a supported Paymos crypto asset.")
    if not isinstance(amount, str):
        raise ValueError(f"{field_prefix}.amount must be a canonical decimal string (never float).")
    if enforce_invoice_scale:
        validate_decimal_amount(amount, currency, allow_zero=True)
    return MoneyAmount(amount=amount, currency=currency)


def _validate_order_and_payment_fields(
    data: Mapping[str, Any],
    *,
    invoice_id: str,
    is_test: bool | None,
) -> tuple[
    str | None,
    MoneyAmount | None,
    str | None,
    MoneyAmount | None,
    MoneyAmount | None,
    MoneyAmount | None,
    MoneyAmount | None,
    int | None,
    str | None,
]:
    """Validate order, payment, chain_id, and checkout URL fields fail-closed."""
    order = data.get("order")
    if order is not None and not isinstance(order, Mapping):
        raise ValueError("order must be an object.")
    payment = data.get("payment")
    if payment is not None and not isinstance(payment, Mapping):
        raise ValueError("payment must be an object.")

    raw_ext_id = data.get("external_order_id")
    if raw_ext_id is None and isinstance(order, Mapping):
        raw_ext_id = order.get("external_id")
    external_order_id = _validate_external_order_id(raw_ext_id)

    payment_url: str | None = None
    for url_key in ("payment_url", "hosted_checkout_url"):
        raw_url = data.get(url_key)
        if raw_url is not None:
            validated_url = validate_checkout_url(raw_url, expected_invoice_id=invoice_id)
            if payment_url is None:
                payment_url = validated_url

    # Atomic same-domain order_money: NEVER borrows currency from payment.
    # Invoice order amounts strictly enforce CRYPTO_MINOR_UNITS / FIAT_MINOR_UNITS.
    if isinstance(order, Mapping):
        order_money = _extract_atomic_money(
            order.get("amount"),
            order.get("currency"),
            field_prefix="order",
            require_crypto=False,
            enforce_invoice_scale=True,
        )
    else:
        order_money = _extract_atomic_money(
            data.get("amount"),
            data.get("currency"),
            field_prefix="order",
            require_crypto=False,
            enforce_invoice_scale=True,
        )

    eff_env = bool(is_test) if is_test is not None else False
    payment_network: str | None = None
    payment_expected: MoneyAmount | None = None
    payment_received: MoneyAmount | None = None
    payment_fee: MoneyAmount | None = None
    payment_net: MoneyAmount | None = None
    chain_id: int | None = None
    if isinstance(payment, Mapping):
        p_net = payment.get("network")
        if p_net is not None:
            if not isinstance(p_net, str) or not is_deposit_network(p_net):
                raise ValueError("Unsupported payment.network.")
            payment_network = p_net
        p_curr = payment.get("currency")
        if payment.get("expected") is not None:
            payment_expected = _extract_atomic_money(
                payment.get("expected"),
                p_curr,
                field_prefix="payment.expected",
                require_crypto=True,
                enforce_invoice_scale=False,
            )
        raw_paid = payment.get("paid")
        raw_received = payment.get("received")
        if raw_paid is not None and raw_received is not None:
            paid_money = _extract_atomic_money(
                raw_paid,
                p_curr,
                field_prefix="payment.paid",
                require_crypto=True,
                enforce_invoice_scale=False,
            )
            recv_money = _extract_atomic_money(
                raw_received,
                p_curr,
                field_prefix="payment.received",
                require_crypto=True,
                enforce_invoice_scale=False,
            )
            if paid_money != recv_money:
                raise ValueError("Conflicting payment.paid and payment.received amounts.")
            payment_received = recv_money
        elif raw_received is not None:
            payment_received = _extract_atomic_money(
                raw_received,
                p_curr,
                field_prefix="payment.received",
                require_crypto=True,
                enforce_invoice_scale=False,
            )
        elif raw_paid is not None:
            payment_received = _extract_atomic_money(
                raw_paid,
                p_curr,
                field_prefix="payment.paid",
                require_crypto=True,
                enforce_invoice_scale=False,
            )
        raw_fee = payment.get("fee") if payment.get("fee") is not None else payment.get("fee_amount")
        if raw_fee is not None:
            payment_fee = _extract_atomic_money(
                raw_fee,
                p_curr,
                field_prefix="payment.fee",
                require_crypto=True,
                enforce_invoice_scale=False,
            )
        raw_net = payment.get("net") if payment.get("net") is not None else payment.get("net_amount")
        if raw_net is not None:
            payment_net = _extract_atomic_money(
                raw_net,
                p_curr,
                field_prefix="payment.net",
                require_crypto=True,
                enforce_invoice_scale=False,
            )
        if p_curr is not None and (not isinstance(p_curr, str) or not is_crypto_currency(p_curr)):
            raise ValueError("payment.currency must be a supported Paymos crypto asset.")
        if (
            payment_network is not None
            and isinstance(p_curr, str)
            and not is_asset_compatible_with_network(p_curr, payment_network, for_withdrawal=False)
        ):
            raise ValueError("payment.currency is incompatible with payment.network.")
        if payment.get("chain_id") is not None:
            if not is_valid_chain_id(payment["chain_id"], is_test=eff_env):
                raise ValueError("payment.chain_id is invalid for the invoice environment.")
            chain_id = payment["chain_id"]

    if data.get("chain_id") is not None:
        if not is_valid_chain_id(data["chain_id"], is_test=eff_env):
            raise ValueError("chain_id is invalid for the invoice environment.")
        if chain_id is not None and chain_id != data["chain_id"]:
            raise ValueError("Conflicting chain_id values between data and data.payment.")
        chain_id = data["chain_id"]

    if (
        payment_network is not None
        and chain_id is not None
        and not is_network_chain_id_compatible(payment_network, chain_id, is_test=eff_env)
    ):
        raise ValueError("chain_id does not match payment_network.")

    return (
        external_order_id,
        order_money,
        payment_network,
        payment_expected,
        payment_received,
        payment_fee,
        payment_net,
        chain_id,
        payment_url,
    )


def sanitize_invoice_state(raw: PaymosInvoiceState | Mapping[str, Any]) -> PaymosInvoiceState:
    """Validate and normalize a raw invoice dict or ``PaymosInvoiceState`` fail-closed."""
    if isinstance(raw, PaymosInvoiceState):
        invoice_id = validate_invoice_id(raw.invoice_id)
        if not is_invoice_status(raw.status):
            raise ValueError("Unsupported Paymos invoice status.")
        expected_final = is_terminal_invoice_status(raw.status)
        if not isinstance(raw.is_final, bool) or raw.is_final != expected_final:
            raise ValueError("is_final must match whether invoice status is terminal.")
        if raw.is_test is not None and not isinstance(raw.is_test, bool):
            raise ValueError("is_test must be a strict bool or None.")
        if raw.project_id is not None:
            validate_resource_id(raw.project_id, field_name="project_id")
        if raw.external_order_id is not None:
            _validate_external_order_id(raw.external_order_id)
        if raw.payment_url is not None:
            validate_checkout_url(raw.payment_url, expected_invoice_id=invoice_id)
        if raw.order_money is not None:
            validate_decimal_amount(
                raw.order_money.amount, raw.order_money.currency, allow_zero=True
            )
        if raw.payment_network is not None and not is_deposit_network(raw.payment_network):
            raise ValueError("Unsupported payment_network.")
        if raw.payment_expected is not None:
            if not is_crypto_currency(raw.payment_expected.currency):
                raise ValueError("payment_expected must use a crypto asset.")
            if raw.payment_network is not None and not is_asset_compatible_with_network(
                raw.payment_expected.currency, raw.payment_network, for_withdrawal=False
            ):
                raise ValueError("payment_expected currency is incompatible with payment_network.")
        if raw.payment_received is not None:
            if not is_crypto_currency(raw.payment_received.currency):
                raise ValueError("payment_received must use a crypto asset.")
            if raw.payment_network is not None and not is_asset_compatible_with_network(
                raw.payment_received.currency, raw.payment_network, for_withdrawal=False
            ):
                raise ValueError("payment_received currency is incompatible with payment_network.")
        if raw.payment_fee is not None:
            if not is_crypto_currency(raw.payment_fee.currency):
                raise ValueError("payment_fee must use a crypto asset.")
            if raw.payment_network is not None and not is_asset_compatible_with_network(
                raw.payment_fee.currency, raw.payment_network, for_withdrawal=False
            ):
                raise ValueError("payment_fee currency is incompatible with payment_network.")
        if raw.payment_net is not None:
            if not is_crypto_currency(raw.payment_net.currency):
                raise ValueError("payment_net must use a crypto asset.")
            if raw.payment_network is not None and not is_asset_compatible_with_network(
                raw.payment_net.currency, raw.payment_network, for_withdrawal=False
            ):
                raise ValueError("payment_net currency is incompatible with payment_network.")
        eff_env = bool(raw.is_test) if raw.is_test is not None else False
        if raw.chain_id is not None:
            if not is_valid_chain_id(raw.chain_id, is_test=eff_env):
                raise ValueError("chain_id is invalid for the invoice environment.")
            if raw.payment_network is not None and not is_network_chain_id_compatible(
                raw.payment_network, raw.chain_id, is_test=eff_env
            ):
                raise ValueError("chain_id does not match payment_network.")
        _validate_opt_unix_ts(raw.created_at, "created_at")
        _validate_opt_unix_ts(raw.updated_at, "updated_at")
        _validate_opt_unix_ts(raw.expires_at, "expires_at")
        _validate_opt_unix_ts(raw.paid_late_at, "paid_late_at")
        _validate_opt_unix_ts(raw.last_occurred_at, "last_occurred_at")
        if not isinstance(raw.paid_late, bool):
            raise ValueError("paid_late must be a strict bool.")
        if raw.paid_late or raw.paid_late_at is not None:
            if raw.status not in LATE_PAYMENT_ALLOWED_STATUSES or not raw.is_final:
                raise ValueError(
                    "paid_late metadata is strictly restricted to final expired or underpaid invoices."
                )
            if raw.paid_late_at is None:
                raise ValueError("paid_late=True requires paid_late_at timestamp.")
            if raw.expires_at is not None and raw.paid_late_at < raw.expires_at:
                raise ValueError("paid_late_at must be >= expires_at.")
        if raw.last_event_id is not None:
            validate_resource_id(raw.last_event_id, field_name="last_event_id")
        return raw

    if not isinstance(raw, Mapping):
        raise ValueError("Invoice state must be a PaymosInvoiceState or mapping.")

    invoice_id = validate_invoice_id(raw.get("invoice_id"))
    status = raw.get("status")
    if not isinstance(status, str) or not is_invoice_status(status):
        raise ValueError("Unsupported Paymos invoice status.")

    expected_final = is_terminal_invoice_status(status)
    raw_final = raw.get("is_final")
    if raw_final is None:
        is_final = expected_final
    elif isinstance(raw_final, bool) and raw_final == expected_final:
        is_final = raw_final
    else:
        raise ValueError("is_final must be a strict bool matching terminal status.")

    raw_is_test = raw.get("is_test")
    if raw_is_test is not None and not isinstance(raw_is_test, bool):
        raise ValueError("is_test must be a strict bool or None.")
    is_test: bool | None = raw_is_test

    project_id = (
        validate_resource_id(raw["project_id"], field_name="project_id")
        if raw.get("project_id") is not None
        else None
    )

    (
        external_order_id,
        order_money,
        payment_network,
        payment_expected,
        payment_received,
        payment_fee,
        payment_net,
        chain_id,
        payment_url,
    ) = _validate_order_and_payment_fields(raw, invoice_id=invoice_id, is_test=is_test)

    payment = raw.get("payment")
    created_at = _validate_opt_unix_ts(raw.get("created_at"), "created_at")
    updated_at = _validate_opt_unix_ts(raw.get("updated_at"), "updated_at")
    expires_raw = raw.get("expires_at")
    if expires_raw is None and isinstance(payment, Mapping):
        expires_raw = payment.get("expires_at")
    expires_at = _validate_opt_unix_ts(expires_raw, "expires_at")

    paid_late_raw = raw.get("paid_late_at")
    if paid_late_raw is None and isinstance(payment, Mapping):
        paid_late_raw = payment.get("paid_late_at")
    paid_late_at = _validate_opt_unix_ts(paid_late_raw, "paid_late_at")

    raw_paid_late = raw.get("paid_late")
    if raw_paid_late is not None and not isinstance(raw_paid_late, bool):
        raise ValueError("paid_late must be a strict bool.")
    if raw_paid_late is False and paid_late_at is not None:
        raise ValueError("paid_late=False contradicts paid_late_at.")
    paid_late = bool(raw_paid_late) or (paid_late_at is not None)

    if paid_late:
        if status not in LATE_PAYMENT_ALLOWED_STATUSES or not is_final:
            raise ValueError(
                "paid_late is only permitted on final expired or underpaid invoices."
            )
        if paid_late_at is None:
            raise ValueError("paid_late=True requires paid_late_at timestamp.")
        if expires_at is not None and paid_late_at < expires_at:
            raise ValueError("paid_late_at must be greater than or equal to expires_at.")

    last_event_id = (
        validate_resource_id(raw["last_event_id"], field_name="last_event_id")
        if raw.get("last_event_id") is not None
        else None
    )
    last_event_type = raw.get("last_event_type")
    if last_event_type is not None and not isinstance(last_event_type, str):
        raise ValueError("last_event_type must be a string or None.")
    last_occurred_at = _validate_opt_unix_ts(raw.get("last_occurred_at"), "last_occurred_at")

    return PaymosInvoiceState(
        invoice_id=invoice_id,
        status=status,
        is_final=is_final,
        is_test=is_test,
        project_id=project_id,
        external_order_id=external_order_id,
        payment_url=payment_url,
        order_money=order_money,
        payment_expected=payment_expected,
        payment_received=payment_received,
        payment_fee=payment_fee,
        payment_net=payment_net,
        payment_network=payment_network,
        chain_id=chain_id,
        created_at=created_at,
        updated_at=updated_at,
        expires_at=expires_at,
        paid_late=paid_late,
        paid_late_at=paid_late_at,
        last_event_id=last_event_id,
        last_event_type=last_event_type,
        last_occurred_at=last_occurred_at,
    )


def invoice_state_from_webhook_event(event: Any) -> PaymosInvoiceState:
    """Convert a verified invoice ``WebhookEvent`` into a sanitized ``PaymosInvoiceState``."""
    event_type = getattr(event, "event_type", None)
    if not isinstance(event_type, str) or not event_type.startswith("invoice."):
        raise ValueError("WebhookEvent is not an invoice.* event.")
    data = getattr(event, "data", None)
    if not isinstance(data, Mapping):
        raise ValueError("WebhookEvent.data must be a mapping.")
    merged: dict[str, Any] = dict(data)
    status = getattr(event, "status", None)
    if status is None:
        allowed = WEBHOOK_EVENT_STATUS_MAP.get(event_type, ())
        status = allowed[0] if len(allowed) == 1 else data.get("status")
    merged["status"] = status
    ev_is_final = getattr(event, "is_final", None)
    if event_type == "invoice.paid_late":
        if ev_is_final is not True and data.get("is_final") is not True:
            raise ValueError("invoice.paid_late requires strict is_final=True.")
        if data.get("paid_late") is not True:
            raise ValueError("invoice.paid_late requires data.paid_late to be strict True.")
        merged["is_final"] = True
        merged["paid_late"] = True
        if merged.get("paid_late_at") is None:
            payment = merged.get("payment")
            if isinstance(payment, Mapping) and payment.get("paid_late_at") is not None:
                merged["paid_late_at"] = payment.get("paid_late_at")
            else:
                merged["paid_late_at"] = getattr(event, "occurred_at", None)
    else:
        merged["is_final"] = (
            ev_is_final
            if ev_is_final is not None
            else is_terminal_invoice_status(str(status))
        )
    merged["last_event_id"] = getattr(event, "event_id", None)
    merged["last_event_type"] = event_type
    merged["last_occurred_at"] = getattr(event, "occurred_at", None)
    return sanitize_invoice_state(merged)


def reconcile_invoice_state(
    existing: PaymosInvoiceState | Mapping[str, Any] | None,
    incoming: PaymosInvoiceState | Mapping[str, Any],
) -> ReconcileResult:
    """Monotonically reconcile ``incoming`` invoice state onto ``existing``."""
    inc = sanitize_invoice_state(incoming)
    if existing is None:
        return ReconcileResult(applied=True, state=inc, reason="initialized")

    cur = sanitize_invoice_state(existing)
    if cur.invoice_id != inc.invoice_id:
        raise ValueError("Cannot reconcile states for different invoice_id values.")

    if cur.is_test is not None and inc.is_test is not None and cur.is_test != inc.is_test:
        raise ValueError("Cannot reconcile live and sandbox states for the same invoice.")

    if cur.project_id is not None and inc.project_id is not None and cur.project_id != inc.project_id:
        raise ValueError("Cannot reconcile states with mismatched project_id.")

    # Stored expires_at is immutable once recorded.
    if cur.expires_at is not None and inc.expires_at is not None and cur.expires_at != inc.expires_at:
        return ReconcileResult(applied=False, state=cur, reason="immutable_expires_at_mismatch")

    # Lock order_money, created_at, and external_order_id immutably on ALL invoices (non-terminal AND terminal).
    if (
        (cur.order_money is not None and inc.order_money is not None and cur.order_money != inc.order_money)
        or (cur.created_at is not None and inc.created_at is not None and cur.created_at != inc.created_at)
        or (
            cur.external_order_id is not None
            and inc.external_order_id is not None
            and cur.external_order_id != inc.external_order_id
        )
    ):
        return ReconcileResult(applied=False, state=cur, reason="immutable_order_mismatch")

    effective_expires_at = cur.expires_at if cur.expires_at is not None else inc.expires_at

    # Validate incoming paid_late_at against immutable stored expires_at and write-once rule.
    if inc.paid_late_at is not None:
        if effective_expires_at is not None and inc.paid_late_at < effective_expires_at:
            return ReconcileResult(applied=False, state=cur, reason="paid_late_before_expires_at")
        if cur.paid_late_at is not None and inc.paid_late_at != cur.paid_late_at:
            return ReconcileResult(applied=False, state=cur, reason="immutable_paid_late_at_mismatch")

    # Duplicate event_id short-circuit (idempotent replay).
    if cur.last_event_id is not None and inc.last_event_id is not None and cur.last_event_id == inc.last_event_id:
        return ReconcileResult(applied=False, state=cur, reason="duplicate_event_id")

    # Enforce strict monotonic transition matrix (`cancelled` ONLY from `awaiting_client`).
    if not can_transition_invoice_status(cur.status, inc.status):
        return ReconcileResult(
            applied=False,
            state=cur,
            reason=f"illegal_transition:{cur.status}->{inc.status}",
        )

    cur_hw = cur.high_water_timestamp
    inc_ts = inc.high_water_timestamp

    reorg_rewound = is_reorg_rewind_transition(cur.status, inc.status)
    if reorg_rewound:
        if inc_ts is None:
            return ReconcileResult(applied=False, state=cur, reason="untimestamped_reorg_rewind")
        if cur_hw is not None and inc_ts < cur_hw:
            return ReconcileResult(applied=False, state=cur, reason="stale_reorg_rewind")

    # Strict per-field monotonic timestamp guards so max(...) never masks stale updated_at / occurred_at.
    if cur.updated_at is not None and inc.updated_at is not None and inc.updated_at < cur.updated_at:
        return ReconcileResult(applied=False, state=cur, reason="stale_updated_at")
    if (
        cur.last_occurred_at is not None
        and inc.last_occurred_at is not None
        and inc.last_occurred_at < cur.last_occurred_at
    ):
        return ReconcileResult(applied=False, state=cur, reason="stale_occurred_at")

    # Reject stale & untimestamped incoming updates on non-terminal AND same-terminal transitions.
    is_non_terminal_target = not is_terminal_invoice_status(inc.status)
    is_same_terminal = is_terminal_invoice_status(cur.status) and cur.status == inc.status
    if cur_hw is not None:
        if inc_ts is None and (is_non_terminal_target or is_same_terminal):
            return ReconcileResult(applied=False, state=cur, reason="untimestamped_update")
        if inc_ts is not None and inc_ts < cur_hw:
            return ReconcileResult(applied=False, state=cur, reason="stale_timestamp")

    # Never downgrade paid_late=True back to False on same-terminal replay.
    eff_paid_late = cur.paid_late or inc.paid_late
    eff_paid_late_at = cur.paid_late_at if cur.paid_late_at is not None else inc.paid_late_at
    if eff_paid_late:
        if inc.status not in LATE_PAYMENT_ALLOWED_STATUSES or not inc.is_final:
            return ReconcileResult(applied=False, state=cur, reason="paid_late_invalid_status")
        if eff_paid_late_at is None:
            return ReconcileResult(applied=False, state=cur, reason="paid_late_missing_timestamp")
        if effective_expires_at is not None and eff_paid_late_at < effective_expires_at:
            return ReconcileResult(applied=False, state=cur, reason="paid_late_before_expires_at")

    # Lock immutable terminal payment fields once cur.is_final is True.
    # For invoice.paid_late on expired/underpaid invoices, allow updating payment_received,
    # payment_fee, and payment_net (including subsequent partial late payments) while keeping
    # order, expires_at, payment_expected, payment_network, chain_id, payment_url, and
    # write-once paid_late_at strictly immutable (and locking payment currency).
    is_late_payment_update = (
        cur.status in LATE_PAYMENT_ALLOWED_STATUSES
        and cur.is_final
        and (inc.last_event_type == "invoice.paid_late" or inc.paid_late)
    )
    if cur.is_final:
        immutable_fields: list[tuple[Any, Any, str]] = [
            (cur.payment_expected, inc.payment_expected, "payment_expected"),
            (cur.payment_network, inc.payment_network, "payment_network"),
            (cur.chain_id, inc.chain_id, "chain_id"),
            (cur.payment_url, inc.payment_url, "payment_url"),
        ]
        if not is_late_payment_update:
            immutable_fields.extend(
                [
                    (cur.payment_received, inc.payment_received, "payment_received"),
                    (cur.payment_fee, inc.payment_fee, "payment_fee"),
                    (cur.payment_net, inc.payment_net, "payment_net"),
                ]
            )
        for cur_val, inc_val, fname in immutable_fields:
            if cur_val is not None and inc_val is not None and cur_val != inc_val:
                return ReconcileResult(
                    applied=False,
                    state=cur,
                    reason=f"immutable_terminal_field_mismatch:{fname}",
                )
        if is_late_payment_update:
            cur_pay_curr: str | None = None
            for m_cur in (cur.payment_expected, cur.payment_received, cur.payment_fee, cur.payment_net):
                if m_cur is not None:
                    cur_pay_curr = m_cur.currency
                    break
            if cur_pay_curr is not None:
                for m_inc, fname in (
                    (inc.payment_received, "payment_received"),
                    (inc.payment_fee, "payment_fee"),
                    (inc.payment_net, "payment_net"),
                ):
                    if m_inc is not None and m_inc.currency != cur_pay_curr:
                        return ReconcileResult(
                            applied=False,
                            state=cur,
                            reason=f"immutable_terminal_field_mismatch:{fname}_currency",
                        )

    eff_order_money = cur.order_money if cur.order_money is not None else inc.order_money
    eff_payment_network = (
        cur.payment_network if (cur.is_final and cur.payment_network is not None)
        else (inc.payment_network if inc.payment_network is not None else cur.payment_network)
    )
    eff_payment_expected = (
        cur.payment_expected if (cur.is_final and cur.payment_expected is not None)
        else (inc.payment_expected if inc.payment_expected is not None else cur.payment_expected)
    )
    eff_payment_received = (
        (inc.payment_received if inc.payment_received is not None else cur.payment_received)
        if is_late_payment_update
        else (
            cur.payment_received if (cur.is_final and cur.payment_received is not None)
            else (inc.payment_received if inc.payment_received is not None else cur.payment_received)
        )
    )
    eff_payment_fee = (
        (inc.payment_fee if inc.payment_fee is not None else cur.payment_fee)
        if is_late_payment_update
        else (
            cur.payment_fee if (cur.is_final and cur.payment_fee is not None)
            else (inc.payment_fee if inc.payment_fee is not None else cur.payment_fee)
        )
    )
    eff_payment_net = (
        (inc.payment_net if inc.payment_net is not None else cur.payment_net)
        if is_late_payment_update
        else (
            cur.payment_net if (cur.is_final and cur.payment_net is not None)
            else (inc.payment_net if inc.payment_net is not None else cur.payment_net)
        )
    )
    if eff_payment_network is not None:
        if eff_payment_expected is not None and not is_asset_compatible_with_network(
            eff_payment_expected.currency, eff_payment_network, for_withdrawal=False
        ):
            if cur.is_final:
                return ReconcileResult(
                    applied=False,
                    state=cur,
                    reason="incompatible_terminal_payment_expected_network",
                )
            eff_payment_expected = inc.payment_expected
        if eff_payment_received is not None and not is_asset_compatible_with_network(
            eff_payment_received.currency, eff_payment_network, for_withdrawal=False
        ):
            if cur.is_final:
                return ReconcileResult(
                    applied=False,
                    state=cur,
                    reason="incompatible_terminal_payment_received_network",
                )
            eff_payment_received = inc.payment_received
        if eff_payment_fee is not None and not is_asset_compatible_with_network(
            eff_payment_fee.currency, eff_payment_network, for_withdrawal=False
        ):
            if cur.is_final:
                return ReconcileResult(
                    applied=False,
                    state=cur,
                    reason="incompatible_terminal_payment_fee_network",
                )
            eff_payment_fee = inc.payment_fee
        if eff_payment_net is not None and not is_asset_compatible_with_network(
            eff_payment_net.currency, eff_payment_network, for_withdrawal=False
        ):
            if cur.is_final:
                return ReconcileResult(
                    applied=False,
                    state=cur,
                    reason="incompatible_terminal_payment_net_network",
                )
            eff_payment_net = inc.payment_net

    eff_chain_id = (
        cur.chain_id if (cur.is_final and cur.chain_id is not None)
        else (inc.chain_id if inc.chain_id is not None else cur.chain_id)
    )
    eff_is_test = inc.is_test if inc.is_test is not None else cur.is_test
    eff_env = bool(eff_is_test) if eff_is_test is not None else False
    if eff_chain_id is not None:
        if not is_valid_chain_id(eff_chain_id, is_test=eff_env):
            return ReconcileResult(applied=False, state=cur, reason="invalid_chain_id_for_env")
        if eff_payment_network is not None and not is_network_chain_id_compatible(
            eff_payment_network, eff_chain_id, is_test=eff_env
        ):
            return ReconcileResult(
                applied=False,
                state=cur,
                reason="incompatible_network_chain_id",
            )

    eff_payment_url = (
        cur.payment_url if (cur.is_final and cur.payment_url is not None)
        else (inc.payment_url if inc.payment_url is not None else cur.payment_url)
    )

    # Idempotent paid_late replay when already recorded on same terminal status
    # and no late-payment financial fields changed.
    late_fin_changed = (
        eff_payment_received != cur.payment_received
        or eff_payment_fee != cur.payment_fee
        or eff_payment_net != cur.payment_net
    )
    if (
        cur.paid_late
        and cur.paid_late_at is not None
        and inc.paid_late
        and cur.status == inc.status
        and cur.last_event_type == "invoice.paid_late"
        and not late_fin_changed
    ):
        return ReconcileResult(applied=False, state=cur, reason="unchanged")

    merged = PaymosInvoiceState(
        invoice_id=cur.invoice_id,
        status=inc.status,
        is_final=inc.is_final,
        is_test=eff_is_test,
        project_id=cur.project_id if cur.project_id is not None else inc.project_id,
        external_order_id=(
            cur.external_order_id if cur.external_order_id is not None else inc.external_order_id
        ),
        payment_url=eff_payment_url,
        order_money=eff_order_money,
        payment_expected=eff_payment_expected,
        payment_received=eff_payment_received,
        payment_fee=eff_payment_fee,
        payment_net=eff_payment_net,
        payment_network=eff_payment_network,
        chain_id=eff_chain_id,
        created_at=cur.created_at if cur.created_at is not None else inc.created_at,
        updated_at=max(t for t in (cur.updated_at, inc.updated_at) if t is not None)
        if (cur.updated_at is not None or inc.updated_at is not None)
        else None,
        expires_at=effective_expires_at,
        paid_late=eff_paid_late,
        paid_late_at=eff_paid_late_at,
        last_event_id=inc.last_event_id if inc.last_event_id is not None else cur.last_event_id,
        last_event_type=inc.last_event_type if inc.last_event_type is not None else cur.last_event_type,
        last_occurred_at=max(t for t in (cur.last_occurred_at, inc.last_occurred_at) if t is not None)
        if (cur.last_occurred_at is not None or inc.last_occurred_at is not None)
        else None,
    )
    if merged == cur:
        return ReconcileResult(applied=False, state=cur, reason="unchanged")
    reason = (
        "paid_late_recorded"
        if (inc.paid_late and not cur.paid_late)
        else (
            "paid_late_updated"
            if (is_late_payment_update and late_fin_changed)
            else ("reorg_rewound" if reorg_rewound else f"transition:{cur.status}->{inc.status}")
        )
    )
    return ReconcileResult(applied=True, state=merged, reason=reason, reorg_rewound=reorg_rewound)


def reconcile_invoice_webhook(
    existing: PaymosInvoiceState | Mapping[str, Any] | None,
    event: Any,
) -> ReconcileResult:
    """Reconcile a verified invoice ``WebhookEvent`` onto ``existing`` invoice state.

    For ``invoice.paid_late``:
    - ALWAYS validates ``order`` and ``payment`` (and checkout URLs, chain_id) even when
      ``existing`` is already present.
    - Enforces strict ``is_final is True`` and ``(paid_late_at or occurred_at) >= expires_at``.
    - Preserves terminal ``expired`` / ``underpaid`` status and write-once ``paid_late_at``.
    """
    event_type = getattr(event, "event_type", None)
    if not isinstance(event_type, str) or not event_type.startswith("invoice."):
        raise ValueError("WebhookEvent is not an invoice.* event.")
    data = getattr(event, "data", None)
    if not isinstance(data, Mapping):
        raise ValueError("WebhookEvent.data must be a mapping.")

    cur = sanitize_invoice_state(existing) if existing is not None else None

    if event_type == "invoice.paid_late":
        invoice_id = validate_invoice_id(data.get("invoice_id"))
        raw_is_test = data.get("is_test")
        if raw_is_test is not None and not isinstance(raw_is_test, bool):
            raise ValueError("data.is_test must be a strict bool.")
        eff_is_test = raw_is_test if raw_is_test is not None else (cur.is_test if cur is not None else None)
        if cur is not None and cur.is_test is not None and eff_is_test is not None and cur.is_test != eff_is_test:
            raise ValueError("Cannot reconcile live and sandbox states for the same invoice.")

        # ALWAYS validate order, payment, chain_id, and checkout URLs even when existing is present!
        _validate_order_and_payment_fields(data, invoice_id=invoice_id, is_test=eff_is_test)

        ev_is_final = getattr(event, "is_final", None)
        if ev_is_final is not True and data.get("is_final") is not True:
            raise ValueError("invoice.paid_late requires strict is_final=True.")
        if data.get("paid_late") is not True:
            raise ValueError("invoice.paid_late requires data.paid_late to be strict True.")

        raw_status = data.get("status")
        if raw_status is not None and raw_status not in LATE_PAYMENT_ALLOWED_STATUSES:
            raise ValueError("invoice.paid_late status must be 'expired' or 'underpaid'.")

        occurred_at = _validate_opt_unix_ts(getattr(event, "occurred_at", None), "occurred_at")
        if occurred_at is None:
            raise ValueError("invoice.paid_late requires occurred_at.")

        payment = data.get("payment")
        paid_late_raw = data.get("paid_late_at")
        if paid_late_raw is None and isinstance(payment, Mapping):
            paid_late_raw = payment.get("paid_late_at")
        if paid_late_raw is not None:
            paid_late_at = _validate_opt_unix_ts(paid_late_raw, "paid_late_at")
        elif cur is not None and cur.paid_late_at is not None:
            paid_late_at = cur.paid_late_at
        else:
            paid_late_at = occurred_at
        assert paid_late_at is not None

        expires_raw = data.get("expires_at")
        if expires_raw is None and isinstance(payment, Mapping):
            expires_raw = payment.get("expires_at")
        inc_expires = _validate_opt_unix_ts(expires_raw, "expires_at")
        if cur is not None and cur.expires_at is not None and inc_expires is not None and cur.expires_at != inc_expires:
            return ReconcileResult(applied=False, state=cur, reason="immutable_expires_at_mismatch")
        eff_expires = cur.expires_at if (cur is not None and cur.expires_at is not None) else inc_expires
        if eff_expires is not None and paid_late_at < eff_expires:
            raise ValueError("invoice.paid_late effective timestamp must be >= expires_at.")

        if cur is not None:
            if cur.status in ("paid", "paid_over", "cancelled"):
                return ReconcileResult(
                    applied=False,
                    state=cur,
                    reason=f"illegal_transition:{cur.status}->paid_late",
                )
            if cur.status in LATE_PAYMENT_ALLOWED_STATUSES:
                if raw_status is not None and raw_status != cur.status:
                    return ReconcileResult(
                        applied=False,
                        state=cur,
                        reason=f"illegal_transition:{cur.status}->{raw_status}",
                    )
                resolved_status = cur.status
            else:
                resolved_status = (
                    raw_status
                    if isinstance(raw_status, str) and raw_status in LATE_PAYMENT_ALLOWED_STATUSES
                    else ("underpaid" if cur.status == "underpaid_waiting" else "expired")
                )
            merged_in: dict[str, Any] = dict(data)
            merged_in["status"] = resolved_status
            merged_in["is_final"] = True
            merged_in["is_test"] = eff_is_test
            merged_in["paid_late"] = True
            merged_in["paid_late_at"] = paid_late_at
            if eff_expires is not None:
                merged_in["expires_at"] = eff_expires
            merged_in["last_event_id"] = getattr(event, "event_id", None)
            merged_in["last_event_type"] = event_type
            merged_in["last_occurred_at"] = occurred_at
            return reconcile_invoice_state(cur, merged_in)

        if raw_status not in LATE_PAYMENT_ALLOWED_STATUSES:
            raise ValueError("invoice.paid_late requires status 'expired' or 'underpaid'.")

    incoming = invoice_state_from_webhook_event(event)
    return reconcile_invoice_state(cur, incoming)


def format_partition_key(is_test: bool, invoice_id: str) -> str:
    """Format a strict environment-isolated invoice partition key ``<live|test>:<invoice_id>``."""
    if not isinstance(is_test, bool):
        raise ValueError("is_test must be a strict bool.")
    iid = validate_invoice_id(invoice_id)
    env = "test" if is_test else "live"
    return f"{env}:{iid}"


def parse_partition_key(raw_key: object) -> tuple[bool, str] | None:
    """Parse ``<live|test>:<invoice_id>`` into ``(is_test, invoice_id)`` or ``None``."""
    if not isinstance(raw_key, str) or ":" not in raw_key:
        return None
    env, iid = raw_key.split(":", 1)
    if env not in ("live", "test"):
        return None
    try:
        valid_id = validate_invoice_id(iid)
    except ValueError:
        return None
    return (env == "test", valid_id)


class PaymosInvoiceReconciler:
    """Thread-safe in-memory monotonic 9-state Paymos invoice reconciler store.

    Partitions invoices strictly by ``(live|sandbox|any, invoice_id)`` so sandbox
    and live states can never cross-contaminate, and ensures stale or out-of-order
    events never overwrite finalized invoice states.
    """

    def __init__(self, *, max_entries: int = 50_000) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer.")
        self._max_entries = max_entries
        self._lock = threading.RLock()
        self._states: dict[str, PaymosInvoiceState] = {}

    @staticmethod
    def _key(invoice_id: str, is_test: bool | None) -> str:
        valid_id = validate_invoice_id(invoice_id)
        if is_test is True:
            return f"test:{valid_id}"
        if is_test is False:
            return f"live:{valid_id}"
        return f"any:{valid_id}"

    def get(self, invoice_id: str, is_test: bool | None = None) -> PaymosInvoiceState | None:
        key = self._key(invoice_id, is_test)
        with self._lock:
            return self._states.get(key)

    def put(self, state: PaymosInvoiceState | Mapping[str, Any]) -> PaymosInvoiceState:
        clean = sanitize_invoice_state(state)
        key = self._key(clean.invoice_id, clean.is_test)
        with self._lock:
            if key not in self._states and len(self._states) >= self._max_entries:
                oldest_key = next(iter(self._states))
                self._states.pop(oldest_key, None)
            self._states[key] = clean
            return clean

    def reconcile(
        self,
        incoming: PaymosInvoiceState | Mapping[str, Any],
        *,
        commit: bool = True,
    ) -> ReconcileResult:
        clean_inc = sanitize_invoice_state(incoming)
        key = self._key(clean_inc.invoice_id, clean_inc.is_test)
        with self._lock:
            existing = self._states.get(key)
            res = reconcile_invoice_state(existing, clean_inc)
            if commit and res.applied:
                if key not in self._states and len(self._states) >= self._max_entries:
                    oldest_key = next(iter(self._states))
                    self._states.pop(oldest_key, None)
                self._states[key] = res.state
            return res

    def reconcile_webhook(
        self,
        event: Any,
        *,
        commit: bool = True,
    ) -> ReconcileResult:
        data = getattr(event, "data", None)
        if not isinstance(data, Mapping):
            raise ValueError("WebhookEvent.data must be a mapping.")
        inv_id = validate_invoice_id(data.get("invoice_id"))
        is_test = getattr(event, "is_test", data.get("is_test"))
        if is_test is not None and not isinstance(is_test, bool):
            raise ValueError("is_test must be a strict bool or None.")
        key = self._key(inv_id, is_test)
        with self._lock:
            existing = self._states.get(key)
            res = reconcile_invoice_webhook(existing, event)
            if commit and res.applied:
                if key not in self._states and len(self._states) >= self._max_entries:
                    oldest_key = next(iter(self._states))
                    self._states.pop(oldest_key, None)
                self._states[key] = res.state
            return res

    def clear(self) -> None:
        with self._lock:
            self._states.clear()

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._states)
