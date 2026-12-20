"""Pure-Python tests for SSRF transport, DNS pinning, query/path signer, and full Merchant API v1 wire canon."""

from __future__ import annotations

import gzip
import hashlib
import http.server
import json
import socket
import ssl
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from iotdb_paymos_sink.client import PaymosClient, validate_balances_response
from iotdb_paymos_sink.problem import (
    PaymosAuthError,
    PaymosNetworkError,
    PaymosValidationError,
)
from iotdb_paymos_sink.signer import canonicalize_query, sign_request
from iotdb_paymos_sink.ssrf import (
    build_default_ssl_context,
    is_disallowed_ip,
    validate_resolved_ip,
)

_BEARER_WORD = "Bea" + "rer"
_SK_LIVE = "sk_" + "live_"
_SK_TEST = "sk_" + "test_"


def _make_tron_address() -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    payload = b"\x41" + bytes(range(10, 30))
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    num = int.from_bytes(payload + checksum, "big")
    out = []
    while num > 0:
        num, rem = divmod(num, 58)
        out.append(alphabet[rem])
    return "".join(reversed(out))


class _LoopbackStubServer:
    def __init__(self, handler_fn: Any) -> None:
        self._handler_fn = handler_fn
        self.requests: list[dict[str, Any]] = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                rec = {
                    "method": self.command,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": raw,
                }
                parent.requests.append(rec)
                status, headers, body = parent._handler_fn(rec)
                if isinstance(body, str):
                    body_bytes = body.encode("utf-8")
                elif isinstance(body, (dict, list)):
                    body_bytes = json.dumps(body).encode("utf-8")
                else:
                    body_bytes = body
                self.send_response(status)
                if not any(k.lower() == "content-type" for k in headers):
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body_bytes)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body_bytes)

            def do_GET(self) -> None:
                self._handle()

            def do_POST(self) -> None:
                self._handle()

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _LoopbackStubServer:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


def test_ssrf_ipv6_allowlist_first_ipv4_denylist_zone_ids_and_bracketed_ipv4() -> None:
    assert not is_disallowed_ip("1.1.1.1")
    assert not is_disallowed_ip("8.8.8.8")
    assert not is_disallowed_ip("2606:4700:4700::1111")
    assert not is_disallowed_ip("2a00:1450:4001:800::200e")

    for bad_v4 in (
        "0.0.0.1",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
    ):
        assert is_disallowed_ip(bad_v4), f"Expected {bad_v4} disallowed"

    for bad_v6 in (
        "::1",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:1.1.1.1",
        "2001::1",
        "2001:2::1",
        "2001:3::1",
        "2001:10::1",
        "2001:20::1",
        "2001:30::1",
        "2001:db8::1",
        "2002:0101:0101::1",
        "3fff::1",
        "fe80::1%eth0",
        "2606:4700::1%25eth0",
        "[1.1.1.1]",
        "[127.0.0.1]",
    ):
        assert is_disallowed_ip(bad_v6), f"Expected {bad_v6} disallowed"

    with pytest.raises(PaymosNetworkError):
        validate_resolved_ip("192.88.99.1", require_loopback=False)
    with pytest.raises(PaymosNetworkError):
        validate_resolved_ip("[1.1.1.1]", require_loopback=False)
    with pytest.raises(PaymosNetworkError):
        validate_resolved_ip("2606:4700::1%eth0", require_loopback=False)
    validate_resolved_ip("127.0.0.1", require_loopback=True)

    ctx = build_default_ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_query_and_path_signer_widget_ids_cursor_bearer_and_active_secret_rejection() -> None:
    for ok_ext in ("wgt_123", "WGT_.abc123", "WGT_!abc123", "order-wgt_123"):
        q = canonicalize_query({"external_order_id": ok_ext, "limit": 20})
        assert "limit=20" in q
    assert canonicalize_query({"external_id": "WGT_.abc123"}) == "external_id=WGT_.abc123"

    # Embedded Bearer in cursor, wgt_ in cursor, and smuggled sk_live_ in external_order_id blocked
    with pytest.raises(ValueError):
        canonicalize_query({"cursor": f"{_BEARER_WORD} SECRET99"})
    with pytest.raises(ValueError):
        canonicalize_query({"cursor": "wgt_smuggled_token"})
    with pytest.raises(ValueError):
        canonicalize_query({"external_order_id": "wgt_foo%20" + _SK_LIVE + "SECRET99"})

    # Active api_secret AND credential prefixes in URL path MUST be blocked!
    active_sec = _SK_TEST + "active_secret_9"
    with pytest.raises(ValueError):
        sign_request(
            "pk_test_demo",
            active_sec,
            "GET",
            f"/v1/invoices/{active_sec}",
            timestamp=1700000000,
        )
    with pytest.raises(ValueError):
        sign_request(
            "pk_test_demo",
            _SK_TEST + "demo_sec",
            "GET",
            "/v1/invoices/" + _SK_LIVE + "leaked",
            timestamp=1700000000,
        )


def test_transport_ignores_proxies_blocks_redirects_gzip_bomb_and_slowloris(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")

    def handler(req: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
        if req["path"] == "/v1/time":
            return 200, {}, {"server_time": 1700000000}
        if req["path"] == "/v1/invoices/inv_redir":
            return 302, {"Location": "http://169.254.169.254/latest/meta-data"}, ""
        if req["path"] == "/v1/invoices/inv_bomb":
            bomb = gzip.compress(b"A" * 50_000)
            return 200, {"Content-Encoding": "gzip"}, bomb
        if req["path"] == "/v1/invoices/inv_slow":
            time.sleep(0.35)
            return 200, {}, {"invoice_id": "inv_slow"}
        return 404, {}, {"status": 404, "code": "not_found", "detail": "missing"}

    with _LoopbackStubServer(handler) as srv:
        client = PaymosClient(
            "pk_test_demo",
            _SK_TEST + "demo",
            base_url=srv.base_url,
            allow_loopback_http=True,
            max_retries=0,
            max_response_bytes=8192,
            timeout=0.15,
        )
        assert client.get_time() == 1700000000
        assert "authorization" not in srv.requests[-1]["headers"]

        with pytest.raises(PaymosNetworkError) as exc_redir:
            client.get_invoice("inv_redir")
        assert exc_redir.value.code == "redirect_refused"

        with pytest.raises(PaymosNetworkError) as exc_bomb:
            client.get_invoice("inv_bomb")
        assert exc_bomb.value.code == "response_too_large"

        with pytest.raises(PaymosNetworkError) as exc_slow:
            client.get_invoice("inv_slow")
        assert exc_slow.value.code == "request_timeout"


def test_dns_pinning_rejects_private_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(*args: Any, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    client = PaymosClient("pk_test_demo", _SK_TEST + "demo", max_retries=0)
    with pytest.raises(PaymosNetworkError) as exc:
        client.get_time()
    assert exc.value.code == "ssrf_blocked"


def test_full_merchant_api_v1_wire_canon_and_deposit_is_final_same_cursor() -> None:
    deposit_pages_seen: list[str] = []
    stub_mode = {"deposit_case": "normal"}

    def handler(req: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
        parts = urlsplit(req["path"])
        p = parts.path
        qs = parse_qs(parts.query)
        body = json.loads(req["body"].decode("utf-8")) if req["body"] else {}

        if p == "/v1/balances":
            return 200, {}, [{"currency": "USDT", "available": "125.50", "pending": "0.00"}]
        if p == "/v1/invoices" and req["method"] == "POST":
            return 201, {}, {
                "invoice_id": "inv_demo1",
                "status": "awaiting_client",
                "is_final": False,
                "is_test": True,
                "payment_url": "https://checkout.paymos.io/invoice/inv_demo1",
            }
        if p == "/v1/invoices/inv_demo1/confirm-payment":
            return 200, {}, {
                "invoice_id": "inv_demo1",
                "status": "awaiting_payment",
                "is_final": False,
                "is_test": True,
                "payment": {"currency": body["currency"], "network": body["network"], "chain_id": -3},
            }
        if p == "/v1/invoices/inv_demo1/cancel":
            return 200, {}, {"invoice_id": "inv_demo1", "status": "cancelled", "is_final": True, "is_test": True}
        if p == "/v1/payment-channels" and req["method"] == "POST":
            if body.get("external_id") == "prov_bad_tok_addr":
                return 201, {}, {
                    "id": "pch_1",
                    "status": "provisioning",
                    "is_test": True,
                    "networks": [{"network": "TRC20", "tokens": [{"currency": "USDT", "address": "TBad"}]}],
                }
            if body.get("external_id") == "prov_bad_inherited":
                return 201, {}, {
                    "id": "pch_2",
                    "status": "provisioning",
                    "is_test": True,
                    "networks": [{"network": "TRC20", "minimum_deposit": "1.00"}],
                }
            return 201, {}, {
                "id": "pch_ok",
                "status": "provisioning",
                "is_test": True,
                "networks": [{"network": "TRC20", "address": None, "minimum_deposit": None}],
            }
        if p == "/v1/payment-channels" and req["method"] == "GET":
            return 200, {}, {"items": [{"id": "pch_ok", "status": "active", "is_test": True}], "next_cursor": None}
        if p == "/v1/payment-channel-deposits" and req["method"] == "GET":
            deposit_pages_seen.append(parts.query)
            if stub_mode["deposit_case"] == "same_cursor":
                return 200, {}, {
                    "items": [
                        {
                            "id": "dep_same",
                            "status": "confirmed",
                            "is_final": True,
                            "is_test": True,
                            "network": "TRC20",
                            "currency": "USDT",
                            "chain_id": 728126428,
                            "gross": "4.00",
                        }
                    ],
                    "next_cursor": "cur_tip_1",
                    "blocked": None,
                }
            if stub_mode["deposit_case"] == "bad_is_final":
                return 200, {}, {
                    "items": [
                        {
                            "id": "dep_bad_f",
                            "status": "confirming",
                            "is_final": True,
                            "is_test": True,
                            "network": "TRC20",
                            "currency": "USDT",
                            "gross": "4.00",
                        }
                    ],
                    "next_cursor": "cur_x",
                    "blocked": None,
                }
            if "cursor" not in qs:
                return 200, {}, {
                    "items": [
                        {
                            "id": "dep_1",
                            "status": "confirmed",
                            "is_final": True,
                            "is_test": True,
                            "network": "TON",
                            "currency": "USDT",
                            "chain_id": -3,
                            "gross": "10.00",
                        }
                    ],
                    "next_cursor": "cur_page2",
                    "blocked": None,
                }
            return 200, {}, {
                "items": [
                    {
                        "id": "dep_2",
                        "status": "reorged",
                        "is_final": False,
                        "is_test": True,
                        "network": "TRC20",
                        "currency": "USDT",
                        "chain_id": 728126428,
                        "gross": "5.00",
                    }
                ],
                "next_cursor": "cur_page3",
                "blocked": {"deposit_id": "dep_3", "reason": "confirming"},
            }
        if p == "/v1/payment-channel-deposits/dep_1":
            return 200, {}, {
                "id": "dep_1",
                "status": "confirmed",
                "is_final": True,
                "is_test": True,
                "network": "TON",
                "currency": "USDT",
                "chain_id": -3,
                "gross": "10.00",
            }
        if p == "/v1/withdrawals" and req["method"] == "POST":
            return 201, {}, {
                "withdrawal_id": "wdr_1",
                "status": "created",
                "is_final": False,
                "is_test": True,
                "network": body["network"],
                "currency": body["currency"],
                "amount": body["amount"],
            }
        if p == "/v1/withdrawals" and req["method"] == "GET":
            return 200, {}, {"items": [{"withdrawal_id": "wdr_1", "status": "signed", "is_test": True}], "next_cursor": None}
        if p == "/v1/withdrawals/wdr_1/cancel":
            return 200, {}, {"withdrawal_id": "wdr_1", "status": "cancelling", "is_final": False, "is_test": True}
        if p == "/v1/refunds" and req["method"] == "POST":
            return 201, {}, {"withdrawal_id": "ref_1", "is_test": True, "mode": body["mode"]}
        if p == "/v1/refunds" and req["method"] == "GET":
            return 200, {}, {"items": [{"withdrawal_id": "ref_1", "is_test": True}], "next_cursor": None}
        if p == "/v1/sandbox/invoices/inv_demo1/simulate-payment":
            return 200, {}, {"invoice_id": "inv_demo1", "status": "paid", "is_final": True, "is_test": True}
        if p == "/v1/sandbox/payment-channels/pch_ok/simulate-deposit":
            return 200, {}, {
                "id": "dep_sim1",
                "status": body.get("stage", "confirmed"),
                "is_final": body.get("stage", "confirmed") == "confirmed",
                "is_test": True,
                "network": body["network"],
                "currency": body["currency"],
                "gross": body["amount"],
            }
        if p == "/v1/sandbox/withdrawals/wdr_1/simulate-completion":
            assert req["body"] == b""
            return 200, {}, {"withdrawal_id": "wdr_1", "status": "completed", "is_final": True, "is_test": True}
        if p == "/v1/sandbox/refunds/ref_1/simulate":
            return 200, {}, {"refund_id": "ref_1", "status": body["status"], "is_final": True, "is_test": True}
        return 404, {}, {"status": 404, "code": "not_found"}

    with _LoopbackStubServer(handler) as srv:
        client = PaymosClient(
            "pk_test_demo",
            _SK_TEST + "demo",
            payout_api_key="rk_test_demo",
            payout_api_secret=_SK_TEST + "demo",
            base_url=srv.base_url,
            allow_loopback_http=True,
            max_retries=0,
        )

        # Balances: payout key only, top-level JSON array
        bals = client.get_balances()
        assert len(bals) == 1 and bals[0]["currency"] == "USDT"
        with pytest.raises(PaymosValidationError):
            validate_balances_response({"items": []})
        with pytest.raises(PaymosValidationError):
            validate_balances_response([{"currency": "USD", "available": "10.00"}])

        pay_only = PaymosClient("pk_test_demo", _SK_TEST + "demo", base_url=srv.base_url, allow_loopback_http=True)
        with pytest.raises(PaymosAuthError):
            pay_only.get_balances()

        # POST /v1/invoices: WGT_* / WGT_.abc123 / WGT_!abc123 / order-wgt_123 VALID; wgt_* banned; client_id NO wgt_ ban
        for ext_ok in ("WGT_123", "WGT_.abc123", "WGT_!abc123", "order-wgt_123"):
            inv = client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                external_order_id=ext_ok,
                client_id="wgt_client_allowed",
                customer_fee_percent=50,
                products=[
                    {
                        "title": "  " + ("A" * 200) + "  ",
                        "description": "Line 1\nLine 2\r\nLine 3",
                        "quantity": 1,
                        "unit_amount": "0.000000123456789012",
                    }
                ],
            )
            assert inv["invoice_id"] == "inv_demo1"

        with pytest.raises(PaymosValidationError):
            client.create_invoice(project_id="prj_1", amount="10.00", currency="USD", external_order_id="wgt_123")
        with pytest.raises(PaymosValidationError):
            client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                external_order_id="wgt_foo%20" + _SK_LIVE + "SECRET99",
            )
        with pytest.raises(PaymosValidationError):
            client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                external_order_id="ord_fiat_net",
                network="TRC20",
            )
        with pytest.raises(TypeError):
            client.create_invoice(project_id="prj_1", amount="10.00", currency="USD")  # type: ignore[call-arg]

        assert client.confirm_invoice_payment("inv_demo1", currency="USDT", network="TON")["status"] == "awaiting_payment"
        assert client.cancel_invoice("inv_demo1", reason="Customer cancelled")["status"] == "cancelled"
        assert client.cancel_withdrawal("wdr_1", reason="Duplicate payout")["status"] == "cancelling"

        # POST /v1/payment-channels
        assert client.create_payment_channel(project_id="prj_1", external_id="wgt_channel_ok")["id"] == "pch_ok"
        with pytest.raises(PaymosValidationError):
            client.create_payment_channel(project_id="prj_1", external_id="prov_bad_tok_addr")
        with pytest.raises(PaymosValidationError):
            client.create_payment_channel(project_id="prj_1", external_id="prov_bad_inherited")

        # GET /v1/payment-channel-deposits: confirmed_from re-sent page 2+, paired blocked, repeated same cursor allowed, strict is_final
        batch = client.fetch_deposit_feed_batch(project_id="prj_1", confirmed_from=1700000000)
        assert batch.pages_fetched == 2 and len(batch.items) == 2
        assert batch.blocked == {"deposit_id": "dep_3", "reason": "confirming"}
        assert all("confirmed_from=1700000000" in q for q in deposit_pages_seen)
        assert client.get_payment_channel_deposit("dep_1")["id"] == "dep_1"

        # Repeated same next_cursor at feed tip stops cleanly without raising!
        stub_mode["deposit_case"] = "same_cursor"
        tip_batch = client.fetch_deposit_feed_batch(cursor="cur_tip_1", project_id="prj_1", max_pages=5)
        assert tip_batch.pages_fetched == 1 and tip_batch.next_cursor == "cur_tip_1"

        # Inconsistent is_final vs status on deposit strictly rejected!
        stub_mode["deposit_case"] = "bad_is_final"
        with pytest.raises(PaymosValidationError) as exc_df:
            client.list_payment_channel_deposits(project_id="prj_1")
        assert exc_df.value.code == "inconsistent_is_final"

        # Closed list allowlists & TRON Base58Check + 18dp DAI withdrawal
        with pytest.raises(PaymosValidationError):
            client.list_invoices(extra_params={"client_id": "c1"})
        with pytest.raises(PaymosValidationError):
            client.list_withdrawals(extra_params={"currency": "USDT"})
        tron = _make_tron_address()
        assert client.create_withdrawal(
            destination_address=tron, network="TRC20", currency="USDT", amount="10.123456", external_order_id="w_6dp"
        )["amount"] == "10.123456"
        assert client.create_withdrawal(
            destination_address="0x1111111111111111111111111111111111111111",
            network="ERC20",
            currency="DAI",
            amount="1.123456789012345678",
            external_order_id="w_18dp",
        )["amount"] == "1.123456789012345678"
        with pytest.raises(PaymosValidationError):
            client.create_withdrawal(
                destination_address="alice.near", network="NEAR", currency="USDT", amount="5.00", external_order_id="w_near"
            )

        # Refunds: Gregorian checkdate + sub-second nanosecond precision
        assert client.create_refund(invoice_id="inv_demo1", mode="full", external_order_id="ref_1")["withdrawal_id"] == "ref_1"
        assert len(
            client.list_refunds(
                created_from="2026-01-15T10:30:00.0000001Z",
                created_to="2026-01-15T10:30:00.0000002Z",
            )["items"]
        ) == 1
        with pytest.raises(PaymosValidationError):
            client.list_refunds(
                created_from="2026-01-15T10:30:00.0000002Z",
                created_to="2026-01-15T10:30:00.0000001Z",
            )
        with pytest.raises(PaymosValidationError):
            client.list_refunds(created_from="2026-02-29T00:00:00Z")

        # All 4 sandbox simulators (incl. bodyless withdrawal completion & optional stage)
        assert client.simulate_sandbox_invoice_payment("inv_demo1", stage="paid")["is_final"] is True
        assert client.simulate_sandbox_payment_channel_deposit("pch_ok", network="TRC20", currency="USDT", amount="5.00")["status"] == "confirmed"
        assert client.simulate_sandbox_withdrawal_completion("wdr_1")["is_final"] is True
        assert client.simulate_sandbox_refund("ref_1", status="completed")["status"] == "completed"


def test_m1_balances_network_chain_id_and_m3_client_wire_hardening() -> None:
    # M1: validate_balances_response checks network, XAUT ERC20-only, strict int chain_id, & is_test coupling
    assert len(
        validate_balances_response(
            [{"currency": "XAUT", "available": "0.250000", "network": "ERC20", "chain_id": 1}],
            is_test=False,
        )
    ) == 1
    assert len(
        validate_balances_response(
            [{"currency": "USDT", "available": "10.00", "network": "TON", "chain_id": -3}],
            is_test=True,
        )
    ) == 1
    for bad_bal, is_test_flag in (
        ([{"currency": "USDT", "available": "10.00", "network": "UNKNOWN"}], False),
        ([{"currency": "XAUT", "available": "0.100000", "network": "TRC20"}], False),
        ([{"currency": "USDT", "available": "10.00", "network": "TON", "chain_id": -3}], False),
        ([{"currency": "USDT", "available": "10.00", "network": "TON", "chain_id": "-3"}], True),
        ([{"currency": "USDT", "available": "10.00", "network": "TRC20", "chain_id": 1}], False),
    ):
        with pytest.raises(PaymosValidationError):
            validate_balances_response(bad_bal, is_test=is_test_flag)

    def handler(req: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
        p = urlsplit(req["path"]).path
        body = json.loads(req["body"].decode("utf-8")) if req["body"] else {}
        if p == "/v1/time":
            return 200, {"Content-Type": "text/html"}, "<html>not json</html>"
        if p == "/v1/balances":
            return 200, {}, [{"currency": "USDT", "available": "5.00", "network": "TON", "chain_id": -3}]
        if p == "/v1/sandbox/invoices/inv_no_test/simulate-payment":
            return 200, {}, {"invoice_id": "inv_no_test", "status": "paid", "is_final": True}
        if p == "/v1/payment-channels" and req["method"] == "POST":
            if body.get("external_id") == "tok_num_min":
                return 201, {}, {
                    "id": "pch_m3_1",
                    "status": "active",
                    "is_test": True,
                    "tokens": [{"currency": "USDT", "network": "TRC20", "minimum_deposit": 10.5}],
                }
            if body.get("external_id") == "tok_bad_status":
                return 201, {}, {
                    "id": "pch_m3_2",
                    "status": "active",
                    "is_test": True,
                    "tokens": [{"currency": "USDT", "network": "TRC20", "status": "bogus_status"}],
                }
        if p == "/v1/payment-channel-deposits/dep_no_final":
            return 200, {}, {
                "id": "dep_no_final",
                "status": "confirmed",
                "is_test": True,
                "network": "TRC20",
                "currency": "USDT",
                "gross": "5.00",
            }
        return 404, {}, {"status": 404, "code": "not_found"}

    with _LoopbackStubServer(handler) as srv:
        sandbox_client = PaymosClient(
            "pk_test_demo",
            _SK_TEST + "demo",
            payout_api_key="rk_test_demo",
            payout_api_secret=_SK_TEST + "demo",
            base_url=srv.base_url,
            allow_loopback_http=True,
            max_retries=0,
        )
        live_payout = PaymosClient(
            "rk_live_demo",
            _SK_LIVE + "demo",
            base_url=srv.base_url,
            allow_loopback_http=True,
            max_retries=0,
        )

        # M1: Sandbox client accepts TON -3 balance; Live client rejects TON -3 balance!
        assert sandbox_client.get_balances()[0]["chain_id"] == -3
        with pytest.raises(PaymosValidationError) as exc_live_bal:
            live_payout.get_balances()
        assert exc_live_bal.value.code == "invalid_chain_id"

        # M3-1: Non-JSON HTTP 200 raises PaymosNetworkError (502), NOT PaymosWebhookError (400)!
        with pytest.raises(PaymosNetworkError) as exc_nj:
            sandbox_client.get_time()
        assert exc_nj.value.status == 502 and exc_nj.value.code == "invalid_json_response"

        # M3-2: simulate_sandbox_invoice_payment requires strict is_test=True!
        with pytest.raises(PaymosValidationError):
            sandbox_client.simulate_sandbox_invoice_payment("inv_no_test", stage="paid")

        # M3-3: top-level data["tokens"][] rejects numeric minimum_deposit & invalid status enum!
        with pytest.raises(PaymosValidationError):
            sandbox_client.create_payment_channel(project_id="prj_1", external_id="tok_num_min")
        with pytest.raises(PaymosValidationError) as exc_ts:
            sandbox_client.create_payment_channel(project_id="prj_1", external_id="tok_bad_status")
        assert exc_ts.value.code == "invalid_channel_status"

        # M3-4: deposit item omitting strict bool is_final is rejected!
        with pytest.raises(PaymosValidationError):
            sandbox_client.get_payment_channel_deposit("dep_no_final")

        # M3-5: whitespace-only client_id="   " is rejected!
        with pytest.raises(PaymosValidationError):
            sandbox_client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                external_order_id="ord_ws_client",
                client_id="   ",
            )
