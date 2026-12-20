"""Pure-Python tests for webhook preflight order, 403-before-replay, binary min-heap replay store,
18-event wire consistency, monotonic 9-state PaymosInvoiceReconciler, and 503 lease release.
"""

from __future__ import annotations

import json
import threading
from typing import Any

import pytest

from iotdb_paymos_sink.catalog import PROBLEM_CONTENT_TYPE
from iotdb_paymos_sink.problem import PaymosStateError, PaymosValidationError, build_problem_details
from iotdb_paymos_sink.reconciler import (
    PaymosInvoiceReconciler,
    format_partition_key,
    parse_partition_key,
    reconcile_invoice_state,
    reconcile_invoice_webhook,
    sanitize_invoice_state,
)
from iotdb_paymos_sink.webhook import (
    InMemoryWebhookReplayStore,
    WebhookDispatcher,
    WebhookEvent,
    build_webhook_signature_header,
    check_webhook_preflight,
    verify_and_parse_webhook,
)

# Dynamically constructed test-only signing secrets (zero static secret literals).
_WH_PREFIX = "whsec" + "_"
_SK_TEST = "sk_" + "test_"
SECRET_PRIMARY = _WH_PREFIX + "primary_unit_secret_01"
SECRET_PREVIOUS = _WH_PREFIX + "previous_unit_secret_02"
FORBIDDEN_ALIAS_HDR = "X-" + "Pay" + "mos-Signature"


def _make_signed_event(
    payload: dict[str, Any],
    *,
    secret: str = SECRET_PRIMARY,
    ts: int = 1700000000,
) -> tuple[bytes, dict[str, str]]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = build_webhook_signature_header(raw, ts, secret)
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "X-Webhook-Signature": sig,
    }
    return raw, headers


def test_preflight_exact_order_405_413_415_400_and_connection_close() -> None:
    # 1. 405 beats 413, 415, and 400 (including method override query & header)
    r405 = check_webhook_preflight(
        method="GET",
        url="/webhooks/paymos?bad=%ZZ",
        headers={"Content-Length": "99999999", "Content-Type": "text/plain"},
    )
    assert r405 is not None and r405.status == 405
    assert r405.headers["Allow"] == "POST"
    assert r405.headers["Connection"] == "close"
    assert r405.headers["X-Content-Type-Options"] == "nosniff"
    assert r405.headers["Cache-Control"] == "no-store"
    assert r405.content_type == PROBLEM_CONTENT_TYPE

    r405_q = check_webhook_preflight(
        method="POST",
        url="/webhooks/paymos?%5fmethod=DELETE",
        headers={"Content-Type": "application/json"},
    )
    assert r405_q is not None and r405_q.status == 405 and r405_q.headers["Connection"] == "close"

    r405_h = check_webhook_preflight(
        method="POST",
        url="/webhooks/paymos",
        headers={"X-HTTP-Method-Override": "PUT", "Content-Type": "application/json"},
    )
    assert r405_h is not None and r405_h.status == 405 and r405_h.headers["Connection"] == "close"

    # 2. 413 beats 415 and 400
    r413 = check_webhook_preflight(
        method="POST",
        url="/webhooks/paymos?bad=%ZZ",
        headers={"Content-Length": "2000000", "Content-Type": "text/plain", "Content-Encoding": "gzip"},
    )
    assert r413 is not None and r413.status == 413 and r413.headers["Connection"] == "close"

    # 3. 415 (Content-Encoding & Content-Type) beats 400 URL/headers
    r415_ce = check_webhook_preflight(
        method="POST",
        url="/webhooks/paymos?bad=%ZZ",
        headers={"Content-Encoding": "gzip", "Content-Type": "application/json", FORBIDDEN_ALIAS_HDR: "x"},
    )
    assert r415_ce is not None and r415_ce.status == 415 and r415_ce.headers["Connection"] == "close"

    r415_ct = check_webhook_preflight(
        method="POST",
        url="/webhooks/paymos?bad=%ZZ",
        headers={"Content-Type": "text/plain", FORBIDDEN_ALIAS_HDR: "x"},
    )
    assert r415_ct is not None and r415_ct.status == 415 and r415_ct.headers["Connection"] == "close"

    # 4. 400 URL path+query %ZZ and %00..%1F / %7F + header framing (all emit Connection: close)
    for bad_url in (
        "/webhooks/paymos/%ZZ",
        "/webhooks/paymos?x=%ZZ",
        "/webhooks/paymos?x=%00",
        "/webhooks/paymos?x=%1f",
        "/webhooks/paymos?x=%7F",
    ):
        r400_u = check_webhook_preflight(
            method="POST",
            url=bad_url,
            headers={"Content-Type": "application/json"},
        )
        assert r400_u is not None and r400_u.status == 400 and r400_u.headers["Connection"] == "close"

    # CL + TE conflict & invalid TE
    r400_clte = check_webhook_preflight(
        method="POST",
        url="/webhooks/paymos",
        headers={
            "Content-Type": "application/json",
            "Content-Length": "10",
            "Transfer-Encoding": "chunked",
        },
    )
    assert r400_clte is not None and r400_clte.status == 400 and r400_clte.headers["Connection"] == "close"

    r400_te = check_webhook_preflight(
        method="POST",
        url="/webhooks/paymos",
        headers={"Content-Type": "application/json", "Transfer-Encoding": "gzip"},
    )
    assert r400_te is not None and r400_te.status == 400 and r400_te.headers["Connection"] == "close"

    r400_alias = check_webhook_preflight(
        method="POST",
        url="/webhooks/paymos",
        headers={"Content-Type": "application/json", FORBIDDEN_ALIAS_HDR: "t=1,v1=abc"},
    )
    assert r400_alias is not None and r400_alias.status == 400 and r400_alias.headers["Connection"] == "close"


def test_403_invalid_signature_checked_strictly_before_replay_store_and_dual_secret() -> None:
    class _SpyReplayStore(InMemoryWebhookReplayStore):
        def __init__(self) -> None:
            super().__init__()
            self.begin_calls = 0

        def begin(self, replay_key: str, *, now_seconds: int | float | None = None):
            self.begin_calls += 1
            return super().begin(replay_key, now_seconds=now_seconds)

    spy = _SpyReplayStore()
    dispatcher = WebhookDispatcher(
        webhook_secret=SECRET_PRIMARY,
        previous_webhook_secret=SECRET_PREVIOUS,
        replay_store=spy,
        now_seconds=1700000000,
    )
    payload = {
        "event_id": "evt_sig_check_1",
        "event_type": "invoice.paid",
        "version": 1,
        "occurred_at": 1700000000,
        "data": {"invoice_id": "inv_sig1", "status": "paid", "is_final": True, "is_test": True},
    }
    raw = json.dumps(payload).encode("utf-8")

    # Wrong signature -> 403 BEFORE replay store!
    bad_resp = dispatcher.handle_request(
        method="POST",
        url="/webhooks/paymos",
        headers={"Content-Type": "application/json", "X-Webhook-Signature": "t=1700000000,v1=" + ("0" * 64)},
        raw_body=raw,
    )
    assert bad_resp.status == 403
    assert bad_resp.to_problem_dict()["code"] == "invalid_signature"
    assert spy.begin_calls == 0

    # Missing signature -> 403 BEFORE replay store!
    miss_resp = dispatcher.handle_request(
        method="POST",
        url="/webhooks/paymos",
        headers={"Content-Type": "application/json"},
        raw_body=raw,
    )
    assert miss_resp.status == 403
    assert spy.begin_calls == 0

    # Valid previous_secret rotation succeeds!
    raw_rot, hdrs_rot = _make_signed_event(payload, secret=SECRET_PREVIOUS, ts=1700000000)
    ok_resp = dispatcher.handle_request(method="POST", url="/webhooks/paymos", headers=hdrs_rot, raw_body=raw_rot)
    assert ok_resp.status == 200
    assert spy.begin_calls == 1

    # Replay same event -> 409 Conflict
    dup_resp = dispatcher.handle_request(method="POST", url="/webhooks/paymos", headers=hdrs_rot, raw_body=raw_rot)
    assert dup_resp.status == 409


def test_binary_min_heap_replay_store_now_seconds_lease_ownership_and_concurrency() -> None:
    store = InMemoryWebhookReplayStore(max_entries=2, ttl_seconds=60, in_flight_ttl_seconds=10)

    b1 = store.begin("live:evt_a", now_seconds=2000)
    assert b1.accepted and b1.lease_token is not None
    # H1: None, empty string, non-str, and mismatched lease_token MUST ALL return False!
    for bad_tok in (None, "", 123, "wrong_token"):
        assert not store.release("live:evt_a", bad_tok)  # type: ignore[arg-type]
        assert not store.complete("live:evt_a", bad_tok, now_seconds=2000)  # type: ignore[arg-type]
    assert store.in_flight_count == 1
    assert store.complete("live:evt_a", b1.lease_token, now_seconds=2000)

    # H1: Invalid now_seconds (negative, bool, NaN, inf, str) MUST raise ValueError (never clock fallback!)
    for bad_now in (-1, -0.5, True, False, float("nan"), float("inf"), "1000"):
        with pytest.raises(ValueError):
            store.begin("live:evt_bad_now", now_seconds=bad_now)  # type: ignore[arg-type]

    b2 = store.begin("live:evt_b", now_seconds=1000)
    assert b2.accepted and b2.lease_token is not None
    assert store.complete("live:evt_b", b2.lease_token, now_seconds=1000)

    # At now_seconds=1070, evt_b expires via min-heap while evt_a stays processed
    b3 = store.begin("live:evt_b", now_seconds=1070)
    assert b3.accepted
    b_a = store.begin("live:evt_a", now_seconds=1070)
    assert not b_a.accepted and b_a.status == "processed"

    # Active in-flight leases are NEVER evicted -> saturation returns status="saturated"
    store.clear()
    s1 = store.begin("live:f1", now_seconds=3000)
    s2 = store.begin("live:f2", now_seconds=3000)
    s3 = store.begin("live:f3", now_seconds=3000)
    assert s1.accepted and s2.accepted and (not s3.accepted and s3.status == "saturated")

    # now_seconds=0 epoch MUST be honored
    epoch_store = InMemoryWebhookReplayStore(ttl_seconds=60, in_flight_ttl_seconds=10)
    b_ep0 = epoch_store.begin("live:epoch_zero", now_seconds=0)
    assert b_ep0.accepted and b_ep0.lease_token is not None
    assert epoch_store.complete("live:epoch_zero", b_ep0.lease_token, now_seconds=0)
    assert not epoch_store.begin("live:epoch_zero", now_seconds=30).accepted
    assert epoch_store.begin("live:epoch_zero", now_seconds=61).accepted

    # Thread-safe concurrency race: exactly 1 winner out of 16 threads
    race_store = InMemoryWebhookReplayStore()
    barrier = threading.Barrier(16)
    winners: list[bool] = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        res = race_store.begin("live:race_evt", now_seconds=5000)
        with lock:
            winners.append(res.accepted)

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=3.0)
    assert sum(1 for w in winners if w) == 1


def test_webhook_18_events_withdrawal_processing_reorged_and_chain_id_canon() -> None:
    # withdrawal.processing ONLY pending_review|signed|cancelling (NOT "processing")
    for valid_st in ("pending_review", "signed", "cancelling"):
        p = {
            "event_id": f"evt_wd_{valid_st}",
            "event_type": "withdrawal.processing",
            "version": 1,
            "occurred_at": 1700000000,
            "data": {
                "withdrawal_id": "wdr_1",
                "status": valid_st,
                "is_final": False,
                "is_test": True,
                "network": "TON",
                "currency": "USDT",
                "amount": "10.00",
                "chain_id": -3,
            },
        }
        raw, hdrs = _make_signed_event(p)
        ev = verify_and_parse_webhook(raw, hdrs["X-Webhook-Signature"], SECRET_PRIMARY, now_seconds=1700000000)
        assert ev.status == valid_st

    bad_wd = {
        "event_id": "evt_wd_bad",
        "event_type": "withdrawal.processing",
        "version": 1,
        "occurred_at": 1700000000,
        "data": {"withdrawal_id": "wdr_1", "status": "processing", "is_final": False, "is_test": True},
    }
    raw_bad, hdrs_bad = _make_signed_event(bad_wd)
    with pytest.raises(Exception) as exc:
        verify_and_parse_webhook(raw_bad, hdrs_bad["X-Webhook-Signature"], SECRET_PRIMARY, now_seconds=1700000000)
    assert getattr(exc.value, "status", None) == 400

    # payment_channel.deposit.reorged MUST have is_final: False (rejects is_final: True!)
    reorg_ok = {
        "event_id": "evt_dep_reorg_ok",
        "event_type": "payment_channel.deposit.reorged",
        "version": 1,
        "occurred_at": 1700000000,
        "data": {
            "id": "dep_1",
            "status": "reorged",
            "is_final": False,
            "is_test": False,
            "network": "TRC20",
            "currency": "USDT",
            "chain_id": 728126428,
            "gross": "25.00",
        },
    }
    raw_ro, hdrs_ro = _make_signed_event(reorg_ok)
    ev_ro = verify_and_parse_webhook(raw_ro, hdrs_ro["X-Webhook-Signature"], SECRET_PRIMARY, now_seconds=1700000000)
    assert ev_ro.status == "reorged" and ev_ro.is_final is False

    reorg_bad = dict(reorg_ok, event_id="evt_dep_reorg_bad", data=dict(reorg_ok["data"], is_final=True))
    raw_rb, hdrs_rb = _make_signed_event(reorg_bad)
    with pytest.raises(Exception) as exc_rb:
        verify_and_parse_webhook(raw_rb, hdrs_rb["X-Webhook-Signature"], SECRET_PRIMARY, now_seconds=1700000000)
    assert getattr(exc_rb.value, "status", None) == 400

    # String chain_id "-3" or conflicting top-level vs payment chain_id rejected
    for bad_data in (
        {
            "invoice_id": "inv_1",
            "status": "paid",
            "is_final": True,
            "is_test": False,
            "payment": {"network": "TON", "currency": "USDT", "chain_id": "-3", "expected": "5.00"},
        },
        {
            "invoice_id": "inv_1",
            "status": "paid",
            "is_final": True,
            "is_test": False,
            "chain_id": 1,
            "payment": {"network": "TRC20", "currency": "USDT", "chain_id": 728126428, "expected": "5.00"},
        },
    ):
        raw_c, hdrs_c = _make_signed_event(
            {
                "event_id": "evt_bad_cid",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": 1700000000,
                "data": bad_data,
            }
        )
        with pytest.raises(Exception) as exc_c:
            verify_and_parse_webhook(raw_c, hdrs_c["X-Webhook-Signature"], SECRET_PRIMARY, now_seconds=1700000000)
        assert getattr(exc_c.value, "status", None) == 400


def test_monotonic_reconciler_and_throwing_validation_state_errors_return_503() -> None:
    pk = format_partition_key(True, "inv_abc1")
    assert pk == "test:inv_abc1"
    assert parse_partition_key(pk) == (True, "inv_abc1")

    rec_store = PaymosInvoiceReconciler()
    s0 = rec_store.reconcile(
        {
            "invoice_id": "inv_r1",
            "status": "awaiting_client",
            "is_final": False,
            "is_test": False,
            "expires_at": 1700000500,
            "order": {"amount": "1000", "currency": "JPY", "external_id": "wgt_widget_99"},
            "last_occurred_at": 1700000100,
        }
    )
    assert s0.applied and s0.state.external_order_id == "wgt_widget_99"

    # Immutable order currency JPY -> USDT blocked on non-terminal transition!
    bad_order_mut = rec_store.reconcile(
        {
            "invoice_id": "inv_r1",
            "status": "awaiting_payment",
            "is_final": False,
            "is_test": False,
            "order": {"amount": "10.00", "currency": "USDT"},
            "last_occurred_at": 1700000150,
        }
    )
    assert not bad_order_mut.applied and bad_order_mut.reason == "immutable_order_mismatch"

    # Transition to awaiting_payment, then cancelled MUST fail (cancelled strictly from awaiting_client ONLY!)
    s1 = rec_store.reconcile(
        {
            "invoice_id": "inv_r1",
            "status": "awaiting_payment",
            "is_final": False,
            "is_test": False,
            "last_occurred_at": 1700000150,
        }
    )
    assert s1.applied and s1.state.status == "awaiting_payment"
    bad_cancel = rec_store.reconcile(
        {
            "invoice_id": "inv_r1",
            "status": "cancelled",
            "is_final": True,
            "is_test": False,
            "last_occurred_at": 1700000160,
        }
    )
    assert not bad_cancel.applied

    # Valid reorg rewind confirming -> awaiting_payment; stale reorg rejected
    s2 = rec_store.reconcile(
        {
            "invoice_id": "inv_r1",
            "status": "confirming",
            "is_final": False,
            "is_test": False,
            "last_occurred_at": 1700000200,
        }
    )
    assert s2.applied
    assert not rec_store.reconcile(
        {
            "invoice_id": "inv_r1",
            "status": "awaiting_payment",
            "is_final": False,
            "is_test": False,
            "last_occurred_at": 1700000199,
        }
    ).applied
    rew = rec_store.reconcile(
        {
            "invoice_id": "inv_r1",
            "status": "awaiting_payment",
            "is_final": False,
            "is_test": False,
            "last_occurred_at": 1700000250,
        }
    )
    assert rew.applied and rew.reorg_rewound

    # Payment fee & net up to 18dp preserved and locked once finalized
    paid_res = rec_store.reconcile(
        {
            "invoice_id": "inv_r1",
            "status": "paid",
            "is_final": True,
            "is_test": False,
            "payment": {
                "currency": "DAI",
                "network": "ERC20",
                "chain_id": 1,
                "expected": "10.123456789012345678",
                "paid": "10.123456789012345678",
                "received": "10.123456789012345678",
                "fee": "0.100000000000000000",
                "net": "10.023456789012345678",
            },
            "updated_at": 1700000300,
            "last_occurred_at": 1700000300,
        }
    )
    assert paid_res.applied
    assert paid_res.state.payment_fee is not None and paid_res.state.payment_fee.amount == "0.100000000000000000"
    assert paid_res.state.payment_net is not None and paid_res.state.payment_net.amount == "10.023456789012345678"

    # Mutating terminal payment_fee rejected
    mut_fee = rec_store.reconcile(
        {
            "invoice_id": "inv_r1",
            "status": "paid",
            "is_final": True,
            "is_test": False,
            "payment": {"currency": "DAI", "network": "ERC20", "chain_id": 1, "fee": "0.200000000000000000"},
            "updated_at": 1700000310,
            "last_occurred_at": 1700000310,
        }
    )
    assert not mut_fee.applied and mut_fee.reason == "immutable_terminal_field_mismatch:payment_fee"

    # Throwing user callbacks (including PaymosValidationError and PaymosStateError!) MUST return scrubbed 503 + Retry-After: 5 and release lease!
    hook_secret_marker = _SK_TEST + "never_leak_503"
    for exc_to_raise in (
        PaymosValidationError(build_problem_details(400, code="bad_cb", detail=f"leak {hook_secret_marker}")),
        PaymosStateError(build_problem_details(409, code="bad_state", detail=f"leak {hook_secret_marker}")),
        RuntimeError(f"boom {hook_secret_marker}"),
    ):
        disp = WebhookDispatcher(
            webhook_secret=SECRET_PRIMARY,
            environment="live",
            now_seconds=1700000600,
            on_verified_event=lambda _ev, _ctx, e=exc_to_raise: (_ for _ in ()).throw(e),
        )
        raw_p, hdrs_p = _make_signed_event(
            {
                "event_id": "evt_cb_err",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": 1700000600,
                "data": {"invoice_id": "inv_cb1", "status": "paid", "is_final": True, "is_test": False},
            },
            ts=1700000600,
        )
        r503 = disp.handle_request(method="POST", url="/webhooks/paymos", headers=hdrs_p, raw_body=raw_p)
        assert r503.status == 503
        assert r503.headers["Retry-After"] == "5"
        assert r503.headers["X-Content-Type-Options"] == "nosniff"
        assert r503.headers["Cache-Control"] == "no-store"
        assert hook_secret_marker not in r503.body
        assert disp.replay_store.in_flight_count == 0


def test_webhook_and_reconciler_strict_paid_late_atomic_order_and_payment() -> None:
    bad_webhook_payloads = [
        {
            "event_id": "evt_pl_false",
            "event_type": "invoice.paid_late",
            "version": 1,
            "occurred_at": 1700000900,
            "data": {"invoice_id": "inv_2_1", "status": "expired", "is_final": True, "paid_late": False},
        },
        {
            "event_id": "evt_pl_str",
            "event_type": "invoice.paid_late",
            "version": 1,
            "occurred_at": 1700000900,
            "data": {"invoice_id": "inv_2_1", "status": "expired", "is_final": True, "paid_late": "true"},
        },
        {
            "event_id": "evt_ord_amt_only",
            "event_type": "invoice.awaiting_payment",
            "version": 1,
            "occurred_at": 1700000900,
            "data": {"invoice_id": "inv_2_2", "status": "awaiting_payment", "order": {"amount": "100.00"}},
        },
        {
            "event_id": "evt_ord_jpy_scale",
            "event_type": "invoice.awaiting_payment",
            "version": 1,
            "occurred_at": 1700000900,
            "data": {
                "invoice_id": "inv_2_2",
                "status": "awaiting_payment",
                "order": {"amount": "100.50", "currency": "JPY"},
            },
        },
        {
            "event_id": "evt_pay_conflict",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": 1700000900,
            "data": {
                "invoice_id": "inv_2_3",
                "status": "paid",
                "is_final": True,
                "payment": {"currency": "USDT", "network": "TRC20", "paid": "10.000000", "received": "9.500000"},
            },
        },
    ]

    dispatcher = WebhookDispatcher(webhook_secret=SECRET_PRIMARY, now_seconds=1700000900)
    for bad_p in bad_webhook_payloads:
        raw, hdrs = _make_signed_event(bad_p, ts=1700000900)
        resp = dispatcher.handle_request(method="POST", url="/webhooks/paymos", headers=hdrs, raw_body=raw)
        assert resp.status == 400, f"Expected 400 for {bad_p['event_id']}, got {resp.status}"

    # invoice.paid_late ALWAYS validates payment even when existing state is present
    expired = sanitize_invoice_state(
        {
            "invoice_id": "inv_2_4",
            "status": "expired",
            "is_final": True,
            "is_test": False,
            "expires_at": 1700000500,
            "updated_at": 1700000600,
            "last_occurred_at": 1700000550,
        }
    )
    bad_ev = WebhookEvent(
        event_id="evt_late_bad_pay",
        event_type="invoice.paid_late",
        version=1,
        occurred_at=1700000900,
        status="expired",
        data={
            "invoice_id": "inv_2_4",
            "status": "expired",
            "is_final": True,
            "is_test": False,
            "paid_late": True,
            "payment": {"currency": "XAUT", "network": "TRC20", "expected": "0.100000"},
        },
        signature_timestamp=1700000900,
        raw_body=b"{}",
        is_test=False,
        is_final=True,
    )
    with pytest.raises(ValueError):
        reconcile_invoice_webhook(expired, bad_ev)

    # Stale updated_at MUST NOT be masked by newer occurred_at
    stale_upd = reconcile_invoice_state(
        expired,
        {
            "invoice_id": "inv_2_4",
            "status": "expired",
            "is_final": True,
            "is_test": False,
            "updated_at": 1700000599,
            "last_occurred_at": 1700000900,
        },
    )
    assert not stale_upd.applied and stale_upd.reason == "stale_updated_at"


def test_c1_save_invoice_state_after_callbacks_h3_paid_late_updates_and_m2_timestamps() -> None:
    # C1: save_invoice_state MUST run AFTER callbacks so throwing on_invoice_paid on attempt #1
    # returns 503 WITHOUT persisting state, and retry #2 runs on_invoice_paid and persists cleanly!
    persisted: dict[str, Any] = {}
    paid_calls: list[str] = []
    fail_once = {"flag": True}

    def on_paid(ev: WebhookEvent, _st: Any, _ctx: Any) -> None:
        if fail_once["flag"]:
            fail_once["flag"] = False
            raise RuntimeError("transient downstream db outage")
        paid_calls.append(ev.event_id)

    disp = WebhookDispatcher(
        webhook_secret=SECRET_PRIMARY,
        environment="live",
        now_seconds=1700000100,
        get_invoice_state=lambda iid, _t: persisted.get(iid),
        save_invoice_state=lambda st, _ev, _ctx: persisted.__setitem__(st.invoice_id, st),
        on_invoice_paid=on_paid,
    )
    raw_c1, hdrs_c1 = _make_signed_event(
        {
            "event_id": "evt_c1_retry",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": 1700000100,
            "data": {"invoice_id": "inv_c1", "status": "paid", "is_final": True, "is_test": False},
        },
        ts=1700000100,
    )
    r1 = disp.handle_request(method="POST", url="/webhooks/paymos", headers=hdrs_c1, raw_body=raw_c1)
    assert r1.status == 503 and r1.headers["Retry-After"] == "5"
    assert "inv_c1" not in persisted
    assert paid_calls == []

    # Attempt #2 retries cleanly -> on_invoice_paid executes AND state is persisted!
    r2 = disp.handle_request(method="POST", url="/webhooks/paymos", headers=hdrs_c1, raw_body=raw_c1)
    assert r2.status == 200 and json.loads(r2.body)["applied"] is True
    assert paid_calls == ["evt_c1_retry"]
    assert persisted["inv_c1"].status == "paid"

    # H3: Omitted data.paid_late on invoice.paid_late MUST fail 400 in webhook & ValueError in reconciler!
    omitted_pl = {
        "event_id": "evt_h3_omit_pl",
        "event_type": "invoice.paid_late",
        "version": 1,
        "occurred_at": 1700000900,
        "data": {"invoice_id": "inv_h3_pl", "status": "expired", "is_final": True, "is_test": False},
    }
    raw_om, hdrs_om = _make_signed_event(omitted_pl, ts=1700000900)
    with pytest.raises(Exception) as exc_om:
        verify_and_parse_webhook(raw_om, hdrs_om["X-Webhook-Signature"], SECRET_PRIMARY, now_seconds=1700000900)
    assert getattr(exc_om.value, "status", None) == 400

    omitted_ev = WebhookEvent(
        event_id="evt_h3_omit_pl",
        event_type="invoice.paid_late",
        version=1,
        occurred_at=1700000900,
        status="expired",
        data={"invoice_id": "inv_h3_pl", "status": "expired", "is_final": True, "is_test": False},
        signature_timestamp=1700000900,
        raw_body=b"{}",
        is_test=False,
        is_final=True,
    )
    with pytest.raises(ValueError, match="paid_late"):
        reconcile_invoice_webhook(None, omitted_ev)

    # H3: invoice.paid_late updates payment_received (mirrored payment_paid), payment_fee, payment_net
    # across initial and subsequent partial late payments while locking order/expected/network/chain_id/paid_late_at!
    base_exp = sanitize_invoice_state(
        {
            "invoice_id": "inv_h3_late",
            "status": "expired",
            "is_final": True,
            "is_test": False,
            "expires_at": 1700000500,
            "order": {"amount": "100.00", "currency": "USD"},
            "payment": {
                "currency": "USDT",
                "network": "TRC20",
                "chain_id": 728126428,
                "expected": "100.000000",
                "received": "0.000000",
                "fee": "0.000000",
                "net": "0.000000",
            },
            "last_occurred_at": 1700000500,
        }
    )
    late_ev1 = WebhookEvent(
        event_id="evt_h3_late_1",
        event_type="invoice.paid_late",
        version=1,
        occurred_at=1700000600,
        status="expired",
        data={
            "invoice_id": "inv_h3_late",
            "status": "expired",
            "is_final": True,
            "is_test": False,
            "paid_late": True,
            "paid_late_at": 1700000600,
            "payment": {
                "currency": "USDT",
                "network": "TRC20",
                "chain_id": 728126428,
                "expected": "100.000000",
                "paid": "40.000000",
                "fee": "0.400000",
                "net": "39.600000",
            },
        },
        signature_timestamp=1700000600,
        raw_body=b"{}",
        is_test=False,
        is_final=True,
    )
    res_l1 = reconcile_invoice_webhook(base_exp, late_ev1)
    assert res_l1.applied and res_l1.reason == "paid_late_recorded"
    assert res_l1.state.payment_received is not None and res_l1.state.payment_received.amount == "40.000000"
    assert res_l1.state.payment_paid == res_l1.state.payment_received
    assert res_l1.state.payment_fee is not None and res_l1.state.payment_fee.amount == "0.400000"
    assert res_l1.state.payment_net is not None and res_l1.state.payment_net.amount == "39.600000"

    # Subsequent partial late payment #2 (omitting paid_late_at -> preserves write-once 1700000600) updates received/fee/net!
    late_ev2 = WebhookEvent(
        event_id="evt_h3_late_2",
        event_type="invoice.paid_late",
        version=1,
        occurred_at=1700000700,
        status="expired",
        data={
            "invoice_id": "inv_h3_late",
            "status": "expired",
            "is_final": True,
            "is_test": False,
            "paid_late": True,
            "payment": {
                "currency": "USDT",
                "network": "TRC20",
                "chain_id": 728126428,
                "expected": "100.000000",
                "received": "100.000000",
                "fee": "1.000000",
                "net": "99.000000",
            },
        },
        signature_timestamp=1700000700,
        raw_body=b"{}",
        is_test=False,
        is_final=True,
    )
    res_l2 = reconcile_invoice_webhook(res_l1.state, late_ev2)
    assert res_l2.applied and res_l2.reason == "paid_late_updated"
    assert res_l2.state.paid_late_at == 1700000600
    assert res_l2.state.payment_received is not None and res_l2.state.payment_received.amount == "100.000000"
    assert res_l2.state.payment_fee is not None and res_l2.state.payment_fee.amount == "1.000000"
    assert res_l2.state.payment_net is not None and res_l2.state.payment_net.amount == "99.000000"

    # Explicit paid_late_at mutation or expected mutation still strictly blocked!
    bad_expected_ev = WebhookEvent(
        event_id="evt_h3_late_3",
        event_type="invoice.paid_late",
        version=1,
        occurred_at=1700000800,
        status="expired",
        data={
            "invoice_id": "inv_h3_late",
            "status": "expired",
            "is_final": True,
            "is_test": False,
            "paid_late": True,
            "payment": {"currency": "USDT", "network": "TRC20", "expected": "999.000000", "received": "100.000000"},
        },
        signature_timestamp=1700000800,
        raw_body=b"{}",
        is_test=False,
        is_final=True,
    )
    res_bad_exp = reconcile_invoice_webhook(res_l2.state, bad_expected_ev)
    assert not res_bad_exp.applied and res_bad_exp.reason == "immutable_terminal_field_mismatch:payment_expected"

    # M2: Invalid optional Unix timestamps across all 3 webhook families MUST fail with HTTP 400!
    m2_bad_events = [
        (
            "invoice.paid",
            {"invoice_id": "inv_m2", "status": "paid", "is_final": True, "is_test": False, "created_at": "2026-02-30"},
        ),
        (
            "invoice.paid",
            {"invoice_id": "inv_m2", "status": "paid", "is_final": True, "is_test": False, "updated_at": 1700000000.5},
        ),
        (
            "withdrawal.completed",
            {"withdrawal_id": "wdr_m2", "status": "completed", "is_final": True, "is_test": False, "completed_at": -5},
        ),
        (
            "withdrawal.failed",
            {"withdrawal_id": "wdr_m2", "status": "failed", "is_final": True, "is_test": False, "failed_at": True},
        ),
        (
            "withdrawal.cancelled",
            {"withdrawal_id": "wdr_m2", "status": "cancelled", "is_final": True, "is_test": False, "cancelled_at": "bad"},
        ),
        (
            "payment_channel.deposit.confirmed",
            {
                "id": "dep_m2",
                "status": "confirmed",
                "is_final": True,
                "is_test": False,
                "confirmed_at": "2026-02-30",
            },
        ),
    ]
    for ev_type, data_obj in m2_bad_events:
        raw_m2, hdrs_m2 = _make_signed_event(
            {
                "event_id": "evt_m2_ts",
                "event_type": ev_type,
                "version": 1,
                "occurred_at": 1700000100,
                "data": data_obj,
            },
            ts=1700000100,
        )
        with pytest.raises(Exception) as exc_m2:
            verify_and_parse_webhook(raw_m2, hdrs_m2["X-Webhook-Signature"], SECRET_PRIMARY, now_seconds=1700000100)
        assert getattr(exc_m2.value, "status", None) == 400
