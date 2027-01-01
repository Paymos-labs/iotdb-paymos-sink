"""Conformance tests pinning tests/fixtures/contract.json (SHA-256 + 20/20 vectors)
and canonical Paymos Merchant API v1 catalog invariants.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from iotdb_paymos_sink.catalog import (
    ASSET_DEPOSIT_NETWORKS,
    ASSET_WITHDRAWAL_NETWORKS,
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    MAINNET_CHAIN_IDS,
    PAYMENT_CHANNEL_NETWORKS,
    STABLECOINS,
    TESTNET_CHAIN_IDS,
    WEBHOOK_EVENT_IS_FINAL,
    WEBHOOK_EVENT_STATUS_MAP,
    WEBHOOK_EVENTS,
    WITHDRAWAL_NETWORKS,
    WITHDRAWAL_STATUSES,
    asset_kind,
    build_hosted_checkout_url,
    currency_minor_units,
    format_minor_amount,
    is_asset_compatible_with_network,
    is_gold_backed_asset,
    is_network_chain_id_compatible,
    is_stablecoin,
    is_valid_chain_id,
    is_valid_checkout_url,
    is_valid_tron_address,
    parse_rfc3339_utc,
    parse_rfc3339_utc_ns,
    validate_decimal_amount,
)
from iotdb_paymos_sink.signer import build_signing_string, sign_request, utf16_len
from iotdb_paymos_sink.webhook import verify_and_parse_webhook

CONTRACT_PATH = Path(__file__).resolve().parent / "fixtures" / "contract.json"
EXPECTED_CONTRACT_SHA256 = "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975"


def _load_contract() -> dict:
    return json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))


def test_contract_json_sha256_pinned() -> None:
    raw = CONTRACT_PATH.read_bytes().replace(b"\r\n", b"\n")
    actual = hashlib.sha256(raw).hexdigest()
    assert actual == EXPECTED_CONTRACT_SHA256


def test_contract_signing_vectors_all_3() -> None:
    contract = _load_contract()
    vectors = contract["vectors"]

    # 1. POST with JSON body
    v_post = vectors["post_signing"]
    signed = sign_request(
        v_post["api_key"],
        v_post["api_secret"],
        v_post["method"],
        v_post["path"],
        query=v_post["query"],
        body=v_post["body"].encode("utf-8"),
        timestamp=v_post["timestamp"],
    )
    assert signed.body_sha256 == v_post["body_sha256"]
    assert signed.authorization == v_post["authorization"]
    assert signed.authorization.endswith(":" + v_post["signature"])
    assert signed.request_timestamp == v_post["timestamp"]

    # 2. POST with empty body -> bodyHash MUST be "" (never sha256(""))
    v_empty = vectors["post_empty_body_signing"]
    signing_str, _, body_hash = build_signing_string(
        v_empty["method"],
        v_empty["path"],
        query=v_empty["query"],
        timestamp=v_empty["timestamp"],
        body=b"",
    )
    assert body_hash == ""
    assert signing_str.endswith("\n")
    signed_empty = sign_request(
        v_empty["api_key"],
        v_empty["api_secret"],
        v_empty["method"],
        v_empty["path"],
        query=v_empty["query"],
        body=b"",
        timestamp=v_empty["timestamp"],
    )
    assert signed_empty.authorization == v_empty["authorization"]
    assert signed_empty.authorization.endswith(":" + v_empty["signature"])

    # 3. GET with sorted RFC 3986 query including repeated values & leading '?'
    v_get = vectors["get_query_signing"]
    signed_get = sign_request(
        v_get["api_key"],
        v_get["api_secret"],
        v_get["method"],
        v_get["path"],
        query=[
            ("status", "paid_over"),
            ("project_id", "prj/a"),
            ("limit", "50"),
            ("status", "paid"),
        ],
        body=b"",
        timestamp=v_get["timestamp"],
    )
    assert "?" + signed_get.canonical_query == v_get["query"]
    assert signed_get.authorization == f"HMAC-SHA256 {v_get['api_key']}:{v_get['signature']}"
    assert signed_get.as_header_dict()["X-Request-Timestamp"] == v_get["timestamp"]


def test_contract_webhook_vector_and_all_16_ton_vectors() -> None:
    contract = _load_contract()
    vectors = contract["vectors"]

    # 4. Canonical dual-v1 webhook vector
    wh = vectors["webhook"]
    ev = verify_and_parse_webhook(
        wh["raw_body"].encode("utf-8"),
        wh["header"],
        wh["secret"],
        tolerance_seconds=wh["tolerance_seconds"],
        now_seconds=wh["now"],
    )
    assert ev.event_id == "evt_123"
    assert ev.event_type == "invoice.paid"
    assert ev.status == "paid"
    assert wh["signature"] in wh["header"]

    # 5..20. All 16 TON webhook vectors
    ton = vectors["ton_webhooks"]
    ton_vectors = ton["vectors"]
    assert len(ton_vectors) == 16
    for vec in ton_vectors:
        parsed = verify_and_parse_webhook(
            vec["raw_body"].encode("utf-8"),
            vec["header"],
            ton["secret"],
            now_seconds=ton["now"],
        )
        assert parsed.event_id == vec["event_id"]
        assert parsed.event_type == vec["event_type"]
        assert parsed.version == vec["version"]
        for expectation in vec["expect"]:
            cur = parsed.data
            for seg in expectation["path"]:
                cur = cur[seg]
            assert cur == expectation["value"], f"Mismatch in TON vector {vec['name']}"


def test_catalog_assets_fiats_networks_chain_ids_and_statuses() -> None:
    # 4 stablecoins vs gold-backed XAUT (NEVER stablecoin)
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert len(CRYPTO_CURRENCIES) == 5
    for sc in STABLECOINS:
        assert is_stablecoin(sc)
        assert not is_gold_backed_asset(sc)
        assert asset_kind(sc) == "stablecoin"
        assert currency_minor_units(sc) == 2
    gold_ticker = "XAUT"
    assert is_gold_backed_asset(gold_ticker)
    assert not is_stablecoin(gold_ticker)
    assert asset_kind(gold_ticker) == "gold_backed"
    assert currency_minor_units(gold_ticker) == 6

    # 45 ISO 4217 fiats: 4 zero-decimal, 2 three-decimal, 39 two-decimal
    assert len(FIAT_CURRENCIES) == 45
    assert sum(1 for dp in FIAT_MINOR_UNITS.values() if dp == 0) == 4
    assert sum(1 for dp in FIAT_MINOR_UNITS.values() if dp == 3) == 2
    assert sum(1 for dp in FIAT_MINOR_UNITS.values() if dp == 2) == 39
    assert format_minor_amount(1000, "JPY") == "1000"
    assert format_minor_amount(1000, "USD") == "10.00"
    assert format_minor_amount(1000, "KWD") == "1.000"
    assert format_minor_amount(1000000, "XAUT") == "1.000000"

    # 13 deposit vs 11 withdrawal/channel networks (NEAR/SUI deposit-only)
    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert PAYMENT_CHANNEL_NETWORKS == WITHDRAWAL_NETWORKS
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    assert is_asset_compatible_with_network("USDT", "NEAR", for_withdrawal=False)
    assert not is_asset_compatible_with_network("USDT", "NEAR", for_withdrawal=True)
    assert is_asset_compatible_with_network("USDC", "SUI", for_withdrawal=False)
    assert not is_asset_compatible_with_network("USDC", "SUI", for_withdrawal=True)
    assert ASSET_DEPOSIT_NETWORKS["XAUT"] == frozenset({"ERC20"})
    assert ASSET_WITHDRAWAL_NETWORKS["XAUT"] == frozenset({"ERC20"})
    assert not is_asset_compatible_with_network("XAUT", "TRC20", for_withdrawal=False)

    # Canonical signed chain_ids; strict int only; TON_TESTNET = -3 rejected on is_test=False
    assert MAINNET_CHAIN_IDS["TRC20"] == 728126428
    assert MAINNET_CHAIN_IDS["SOL"] == -2
    assert MAINNET_CHAIN_IDS["TON"] == -239
    assert MAINNET_CHAIN_IDS["NEAR"] == -15
    assert MAINNET_CHAIN_IDS["SUI"] == -21
    assert TESTNET_CHAIN_IDS["TON_TESTNET"] == -3
    assert is_valid_chain_id(728126428, is_test=False)
    assert is_valid_chain_id(-239, is_test=False)
    assert is_valid_chain_id(-2, is_test=False)
    assert is_valid_chain_id(-15, is_test=False)
    assert is_valid_chain_id(-21, is_test=False)
    assert not is_valid_chain_id(-3, is_test=False)
    assert is_valid_chain_id(-3, is_test=True)
    assert not is_valid_chain_id("-3", is_test=True)
    assert not is_valid_chain_id(True, is_test=True)
    assert is_network_chain_id_compatible("TON", -239, is_test=False)
    assert is_network_chain_id_compatible("TON", -3, is_test=True)
    assert not is_network_chain_id_compatible("TON", -3, is_test=False)
    assert not is_network_chain_id_compatible("TRC20", -239, is_test=False)

    # 9 invoice statuses, 7 canonical withdrawal statuses, 18 webhook events
    assert len(INVOICE_STATUSES) == 9
    assert len(WITHDRAWAL_STATUSES) == 7
    assert "processing" not in WITHDRAWAL_STATUSES
    assert WEBHOOK_EVENT_STATUS_MAP["withdrawal.processing"] == ("pending_review", "signed", "cancelling")
    assert WEBHOOK_EVENT_STATUS_MAP["withdrawal.completion_rewound"] == ("signed",)
    assert WEBHOOK_EVENT_IS_FINAL["payment_channel.deposit.reorged"] is False
    assert WEBHOOK_EVENT_IS_FINAL["payment_channel.deposit.confirmed"] is True
    assert len(WEBHOOK_EVENTS) == 18


def test_tron_base58check_decimal_amounts_checkout_urls_utf16_and_rfc3339_ns() -> None:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    payload = b"\x41" + bytes(range(1, 21))
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    num = int.from_bytes(payload + checksum, "big")
    chars = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(alphabet[rem])
    valid_tron = "".join(reversed(chars))
    assert len(valid_tron) == 34 and valid_tron.startswith("T")
    assert is_valid_tron_address(valid_tron)

    bad_char = "2" if valid_tron[-1] != "2" else "3"
    assert not is_valid_tron_address(valid_tron[:-1] + bad_char)
    assert not is_valid_tron_address("0x742d35Cc6634C0532925a3b844Bc454e4438f44e")
    assert not is_valid_tron_address("TShort")

    assert validate_decimal_amount("100.00", "USDT") == "100.00"
    assert validate_decimal_amount("0.123456", "XAUT") == "0.123456"
    assert validate_decimal_amount("500", "JPY") == "500"
    assert validate_decimal_amount("1.234", "KWD") == "1.234"
    with pytest.raises(ValueError):
        validate_decimal_amount(100.0, "USDT")
    with pytest.raises(ValueError):
        validate_decimal_amount("100.001", "USDT")
    with pytest.raises(ValueError):
        validate_decimal_amount("10.5", "JPY")

    u1 = build_hosted_checkout_url("inv_abc123")
    u2 = build_hosted_checkout_url("inv_abc123", short=True)
    assert is_valid_checkout_url(u1, expected_invoice_id="inv_abc123")
    assert is_valid_checkout_url(u2, expected_invoice_id="inv_abc123")
    assert not is_valid_checkout_url(u1, expected_invoice_id="inv_other")
    assert not is_valid_checkout_url("javascript:alert(1)")
    assert not is_valid_checkout_url("data:text/html,<script>alert(1)</script>")
    assert not is_valid_checkout_url("//evil.example/invoice/inv_abc123")
    assert not is_valid_checkout_url("/\\evil.example/invoice/inv_abc123")
    assert not is_valid_checkout_url("https://user@checkout.paymos.io/invoice/inv_abc123")
    assert not is_valid_checkout_url("https://checkout.paymos.io:444/invoice/inv_abc123")
    assert not is_valid_checkout_url("https://checkout.paymos.io/invoice/inv_abc123?x=1")

    assert utf16_len("hello") == 5
    assert utf16_len("\U0001f680") == 2

    # RFC 3339 Gregorian calendar check + sub-second nanosecond precision
    dt = parse_rfc3339_utc("2024-02-29T10:30:00Z")
    assert dt.year == 2024 and dt.month == 2 and dt.day == 29
    t1 = parse_rfc3339_utc_ns("2026-01-15T10:30:00.0000001Z")
    t2 = parse_rfc3339_utc_ns("2026-01-15T10:30:00.0000002Z")
    assert t1 < t2
    with pytest.raises(ValueError):
        parse_rfc3339_utc_ns("2026-02-29T00:00:00Z")
    with pytest.raises(ValueError):
        parse_rfc3339_utc_ns("2026-04-31T00:00:00Z")
    with pytest.raises(ValueError):
        parse_rfc3339_utc("1700000000")
