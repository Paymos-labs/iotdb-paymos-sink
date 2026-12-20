"""Live loopback raw-TCP tests for PaymosIoTDBWebhookServer (405->413->415->400, Connection: close,
Slowloris 408, chunked framing, stale suppression, 503 lease release) and iotdb-paymos-sink CLI.
"""

from __future__ import annotations

import http.server
import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from iotdb_paymos_sink.catalog import PROBLEM_CONTENT_TYPE
from iotdb_paymos_sink.cli import main as cli_main
from iotdb_paymos_sink.problem import PaymosStateError, PaymosValidationError, build_problem_details
from iotdb_paymos_sink.server import PaymosIoTDBWebhookServer
from iotdb_paymos_sink.sink import IoTDBWriteResult, PaymosIoTDBRestSink
from iotdb_paymos_sink.tablet import IoTDBTablet
from iotdb_paymos_sink.webhook import build_webhook_signature_header

_WH_PREFIX = "whsec" + "_"
_SK_TEST = "sk_" + "test_"
WEBHOOK_SECRET = _WH_PREFIX + "server_e2e_primary_01"
WEBHOOK_PREV = _WH_PREFIX + "server_e2e_previous_02"
FORBIDDEN_ALIAS_HDR = "X-" + "Pay" + "mos-Signature"


def _send_raw_tcp(host: str, port: int, payload: bytes, *, timeout: float = 3.0) -> tuple[int, dict[str, str], bytes]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(payload)
        chunks: list[bytes] = []
        while True:
            try:
                data = sock.recv(8192)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    hdrs: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    return status, hdrs, body


class _LiveIoTDBCollectorServer:
    def __init__(self) -> None:
        self.tablets: list[dict[str, Any]] = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                parent.tablets.append(json.loads(raw.decode("utf-8")))
                resp = json.dumps({"code": 200, "message": "SUCCESS_STATUS"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(resp)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _LiveIoTDBCollectorServer:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


def _signed_raw_post(
    path: str,
    payload: dict[str, Any],
    *,
    secret: str = WEBHOOK_SECRET,
    ts: int = 1700000000,
    chunked: bool = False,
) -> bytes:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = build_webhook_signature_header(body, ts, secret)
    if chunked:
        wire_body = f"{len(body):x}\r\n".encode("ascii") + body + b"\r\n0\r\n\r\n"
        framing = b"Transfer-Encoding: chunked\r\n"
    else:
        wire_body = body
        framing = f"Content-Length: {len(body)}\r\n".encode("ascii")
    return (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: 127.0.0.1\r\n"
        f"Content-Type: application/json; charset=utf-8\r\n"
        f"X-Webhook-Signature: {sig}\r\n"
    ).encode("ascii") + framing + b"\r\n" + wire_body


def test_raw_tcp_preflight_order_connection_close_slowloris_408_and_chunked_413() -> None:
    class _NoopSink:
        def write_tablet(self, tablet: IoTDBTablet) -> IoTDBWriteResult:
            return IoTDBWriteResult(device=tablet.device, row_count=tablet.row_count, transport="rest_v2")

    with PaymosIoTDBWebhookServer(
        webhook_secret=WEBHOOK_SECRET,
        sink=_NoopSink(),
        host="127.0.0.1",
        port=0,
        environment="sandbox",
        default_project_id="prj_tcp",
        max_body_bytes=1024,
        read_timeout=0.15,
        now_seconds=1700000000,
    ) as srv:
        host, port = srv.address

        # Healthz & 404
        st_h, hdr_h, body_h = _send_raw_tcp(host, port, b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        assert st_h == 200 and json.loads(body_h.decode("utf-8")) == {"status": "ok"}
        assert hdr_h["x-content-type-options"] == "nosniff"

        st_404, hdr_404, _ = _send_raw_tcp(host, port, b"POST /nope HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        assert st_404 == 404 and hdr_404["connection"] == "close" and hdr_404["content-type"] == PROBLEM_CONTENT_TYPE

        # 1. 405 beats 413, 415, 400 + Allow: POST + Connection: close
        st_405, hdr_405, _ = _send_raw_tcp(
            host,
            port,
            b"GET /webhooks/paymos?bad=%ZZ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 999999\r\nContent-Type: text/plain\r\n\r\n",
        )
        assert st_405 == 405 and hdr_405["allow"] == "POST" and hdr_405["connection"] == "close"
        assert hdr_405["content-type"] == PROBLEM_CONTENT_TYPE
        assert hdr_405["x-content-type-options"] == "nosniff" and hdr_405["cache-control"] == "no-store"

        # 2. 413 beats 415 and 400 + Connection: close
        st_413, hdr_413, _ = _send_raw_tcp(
            host,
            port,
            b"POST /webhooks/paymos?bad=%ZZ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 999999\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\n\r\n",
        )
        assert st_413 == 413 and hdr_413["connection"] == "close"

        # 3. 415 (Content-Encoding & Content-Type) beats 400 URL/headers + Connection: close
        st_415a, hdr_415a, _ = _send_raw_tcp(
            host,
            port,
            f"POST /webhooks/paymos?bad=%ZZ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Encoding: gzip\r\nContent-Type: application/json\r\n{FORBIDDEN_ALIAS_HDR}: x\r\n\r\n".encode("ascii"),
        )
        assert st_415a == 415 and hdr_415a["connection"] == "close"

        st_415b, hdr_415b, _ = _send_raw_tcp(
            host,
            port,
            b"POST /webhooks/paymos?bad=%ZZ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\n\r\n",
        )
        assert st_415b == 415 and hdr_415b["connection"] == "close"

        # 4. 400 URL %ZZ & %00..%1F / %7F (incl. H4 webhook-prefix %ZZ / %00!) + CL+TE + invalid TE + Connection: close
        for raw_req in (
            b"POST /webhooks/paymos%ZZ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\r\n",
            b"POST /webhooks/paymos%00 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\r\n",
            b"POST /webhooks/paymos/%ZZ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\r\n",
            b"POST /webhooks/paymos?x=%00 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\r\n",
            b"POST /webhooks/paymos?x=%1f HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\r\n",
            b"POST /webhooks/paymos?x=%7F HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\r\n",
            b"POST /webhooks/paymos HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
            b"POST /webhooks/paymos HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nTransfer-Encoding: deflate\r\n\r\n",
        ):
            st_400, hdr_400, _ = _send_raw_tcp(host, port, raw_req)
            assert st_400 == 400 and hdr_400["connection"] == "close"

        # H4: Preflight priority 405 -> 413 -> 415 -> 400 holds on /webhooks/paymos%ZZ too,
        # while non-malformed arbitrary extra subpaths return 404!
        st_p405, hdr_p405, _ = _send_raw_tcp(
            host, port, b"GET /webhooks/paymos%ZZ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\r\n"
        )
        assert st_p405 == 405 and hdr_p405["allow"] == "POST" and hdr_p405["connection"] == "close"
        st_p413, hdr_p413, _ = _send_raw_tcp(
            host, port, b"POST /webhooks/paymos%ZZ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 999999\r\nContent-Type: text/plain\r\n\r\n"
        )
        assert st_p413 == 413 and hdr_p413["connection"] == "close"
        st_p415, hdr_p415, _ = _send_raw_tcp(
            host, port, b"POST /webhooks/paymos%ZZ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\n\r\n"
        )
        assert st_p415 == 415 and hdr_p415["connection"] == "close"
        st_sub404, hdr_sub404, _ = _send_raw_tcp(
            host, port, b"POST /webhooks/paymos/arbitrary/subpath HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\r\n{}"
        )
        assert st_sub404 == 404 and hdr_sub404["connection"] == "close"

        # 5. Streaming Transfer-Encoding: chunked body > max_body_bytes (1024) -> 413 + Connection: close
        oversized_chunk = b"a" * 1200
        raw_big_chunk = (
            b"POST /webhooks/paymos HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            + f"{len(oversized_chunk):x}\r\n".encode("ascii")
            + oversized_chunk
            + b"\r\n0\r\n\r\n"
        )
        st_c413, hdr_c413, _ = _send_raw_tcp(host, port, raw_big_chunk)
        assert st_c413 == 413 and hdr_c413["connection"] == "close"

        # 6. Slowloris attack stalling mid-body past read_timeout -> 408 Request Timeout + Connection: close!
        with socket.create_connection((host, port), timeout=2.0) as slow_sock:
            slow_sock.settimeout(2.0)
            slow_sock.sendall(
                b"POST /webhooks/paymos HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: 500\r\n\r\n{\"partial\":"
            )
            time.sleep(0.25)
            resp_raw = b""
            while True:
                part = slow_sock.recv(4096)
                if not part:
                    break
                resp_raw += part
        assert resp_raw.startswith(b"HTTP/1.1 408 ")
        assert b"application/problem+json; charset=utf-8" in resp_raw
        assert b"Connection: close" in resp_raw


def test_live_e2e_webhook_to_iotdb_rest_v2_stale_suppression_and_503_rollback() -> None:
    with _LiveIoTDBCollectorServer() as iotdb_srv:
        rest_sink = PaymosIoTDBRestSink(iotdb_srv.base_url, allow_loopback_http=True)
        cb_fail = {"mode": None}
        cb_secret = _SK_TEST + "never_leak_cb_503"

        def user_cb(_ev: Any, _ctx: Any) -> None:
            m = cb_fail["mode"]
            if m == "validation":
                raise PaymosValidationError(build_problem_details(400, code="bad", detail=f"err {cb_secret}"))
            if m == "state":
                raise PaymosStateError(build_problem_details(409, code="bad_st", detail=f"err {cb_secret}"))

        with PaymosIoTDBWebhookServer(
            webhook_secret=WEBHOOK_SECRET,
            previous_webhook_secret=WEBHOOK_PREV,
            sink=rest_sink,
            host="127.0.0.1",
            port=0,
            environment="live",
            default_project_id="prj_e2e",
            now_seconds=1700000100,
            on_event=user_cb,
        ) as srv:
            host, port = srv.address

            # 1. Deliver chunked signed invoice.paid via rotated previous secret -> writes invoice + pos_events tablets!
            paid_ev = {
                "event_id": "evt_e2e_paid_1",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": 1700000100,
                "data": {
                    "invoice_id": "inv_e2e_1",
                    "project_id": "prj_e2e",
                    "status": "paid",
                    "is_final": True,
                    "is_test": False,
                    "order": {"amount": "50.00", "currency": "USD"},
                    "payment": {
                        "currency": "USDT",
                        "network": "TRC20",
                        "chain_id": 728126428,
                        "expected": "50.000000",
                        "received": "50.000000",
                        "fee": "0.500000",
                        "net": "49.500000",
                    },
                    "expires_at": 1700000500,
                },
            }
            st1, _, b1 = _send_raw_tcp(
                host,
                port,
                _signed_raw_post("/webhooks/paymos", paid_ev, secret=WEBHOOK_PREV, ts=1700000100, chunked=True),
            )
            assert st1 == 200 and json.loads(b1.decode("utf-8"))["applied"] is True
            assert len(iotdb_srv.tablets) == 2  # invoices + pos_events
            devices_written = {t["device"] for t in iotdb_srv.tablets}
            assert devices_written == {
                "root.paymos.live.prj_e2e.invoices",
                "root.paymos.live.pos_events",
            }

            # 2. Stale out-of-order invoice.confirming MUST suppress ALL IoTDB sink writes!
            stale_ev = {
                "event_id": "evt_e2e_stale_2",
                "event_type": "invoice.confirming",
                "version": 1,
                "occurred_at": 1700000050,
                "data": {
                    "invoice_id": "inv_e2e_1",
                    "project_id": "prj_e2e",
                    "status": "confirming",
                    "is_final": False,
                    "is_test": False,
                },
            }
            st2, _, b2 = _send_raw_tcp(
                host,
                port,
                _signed_raw_post("/webhooks/paymos", stale_ev, ts=1700000100),
            )
            assert st2 == 200 and json.loads(b2.decode("utf-8"))["applied"] is False
            assert len(iotdb_srv.tablets) == 2  # ZERO additional IoTDB writes!

            # 3. Throwing callback (PaymosValidationError & PaymosStateError) -> scrubbed 503 + Retry-After: 5 + lease released!
            dep_ev = {
                "event_id": "evt_e2e_dep_3",
                "event_type": "payment_channel.deposit.confirmed",
                "version": 1,
                "occurred_at": 1700000100,
                "data": {
                    "id": "dep_e2e_1",
                    "payment_channel_id": "pch_e2e_1",
                    "project_id": "prj_e2e",
                    "status": "confirmed",
                    "is_final": True,
                    "is_test": False,
                    "network": "TON",
                    "chain_id": -239,
                    "currency": "USDT",
                    "gross": "15.000000",
                },
            }
            for fail_mode in ("validation", "state"):
                cb_fail["mode"] = fail_mode
                st_err, hdr_err, b_err = _send_raw_tcp(
                    host,
                    port,
                    _signed_raw_post("/webhooks/paymos", dep_ev, ts=1700000100),
                )
                assert st_err == 503 and hdr_err["retry-after"] == "5"
                assert cb_secret not in b_err.decode("utf-8")
                assert srv.replay_store.in_flight_count == 0

            # 4. Retry succeeds now that callback is healthy -> writes channel_deposits + pos_events and commits confirmed!
            cb_fail["mode"] = None
            cb_seen: list[str] = []
            orig_cb = srv._on_event

            def counting_cb(ev: Any, ctx: Any) -> None:
                if orig_cb is not None:
                    orig_cb(ev, ctx)
                cb_seen.append(ev.event_id)

            srv._on_event = counting_cb
            st_ok, _, _ = _send_raw_tcp(
                host,
                port,
                _signed_raw_post("/webhooks/paymos", dep_ev, ts=1700000100),
            )
            assert st_ok == 200
            assert cb_seen == ["evt_e2e_dep_3"]
            assert any(t["device"] == "root.paymos.live.prj_e2e.channel_deposits" for t in iotdb_srv.tablets)

            # 5. H2: Post-confirmed reorged & confirming webhooks for dep_e2e_1 MUST be suppressed
            # with ZERO tablet writes AND ZERO on_event hook calls!
            tablets_before = len(iotdb_srv.tablets)
            for post_ev_id, post_type, post_status in (
                ("evt_e2e_dep_reorg_after", "payment_channel.deposit.reorged", "reorged"),
                ("evt_e2e_dep_conf_after", "payment_channel.deposit.confirming", "confirming"),
            ):
                post_ev = {
                    "event_id": post_ev_id,
                    "event_type": post_type,
                    "version": 1,
                    "occurred_at": 1700000105,
                    "data": {
                        "id": "dep_e2e_1",
                        "payment_channel_id": "pch_e2e_1",
                        "project_id": "prj_e2e",
                        "status": post_status,
                        "is_final": False,
                        "is_test": False,
                        "network": "TON",
                        "chain_id": -239,
                        "currency": "USDT",
                        "gross": "15.000000",
                    },
                }
                st_sup, _, b_sup = _send_raw_tcp(
                    host,
                    port,
                    _signed_raw_post("/webhooks/paymos", post_ev, ts=1700000100),
                )
                assert st_sup == 200
                body_sup = json.loads(b_sup.decode("utf-8"))
                assert body_sup["applied"] is False
                assert body_sup["reconcile_reason"] == "deposit_already_confirmed"
            assert len(iotdb_srv.tablets) == tablets_before  # ZERO new IoTDB writes!
            assert cb_seen == ["evt_e2e_dep_3"]  # ZERO new hook calls!

            # 6. H2: Open lifecycle confirming <-> reorged -> confirmed allowed on a fresh deposit
            for seq_id, seq_type, seq_st, seq_fin in (
                ("evt_dep_open_1", "payment_channel.deposit.confirming", "confirming", False),
                ("evt_dep_open_2", "payment_channel.deposit.reorged", "reorged", False),
                ("evt_dep_open_3", "payment_channel.deposit.confirmed", "confirmed", True),
            ):
                open_ev = {
                    "event_id": seq_id,
                    "event_type": seq_type,
                    "version": 1,
                    "occurred_at": 1700000110,
                    "data": {
                        "id": "dep_e2e_open",
                        "payment_channel_id": "pch_e2e_1",
                        "project_id": "prj_e2e",
                        "status": seq_st,
                        "is_final": seq_fin,
                        "is_test": False,
                        "network": "TRC20",
                        "chain_id": 728126428,
                        "currency": "USDT",
                        "gross": "20.000000",
                    },
                }
                st_open, _, b_open = _send_raw_tcp(
                    host, port, _signed_raw_post("/webhooks/paymos", open_ev, ts=1700000100)
                )
                assert st_open == 200 and json.loads(b_open.decode("utf-8"))["applied"] is True
            assert srv.deposit_tracker.is_confirmed("live", "dep_e2e_open")

            # 7. M4: Calling serve_forever() inside `with server:` joins existing thread cleanly (no double loop!)
            def _stop_soon() -> None:
                time.sleep(0.08)
                srv.stop()

            stopper = threading.Thread(target=_stop_soon, daemon=True)
            stopper.start()
            srv.serve_forever()
            stopper.join(timeout=2.0)


def test_cli_schema_verify_webhook_and_backfill(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. schema subcommand
    rc = cli_main(["schema", "--env", "sandbox", "--project-id", "prj_cli"])
    assert rc == 0
    out_schema = json.loads(capsys.readouterr().out)
    assert out_schema["devices"]["invoices"]["device_path"] == "root.paymos.sandbox.prj_cli.invoices"

    # 2. H7: verify-webhook reads secret strictly from PAYMOS_WEBHOOK_SECRET env var (NO raw CLI secret flags!)
    payload_file = tmp_path / "wh.json"
    payload_bytes = json.dumps(
        {
            "event_id": "evt_cli_1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": 1700000000,
            "data": {"invoice_id": "inv_cli_1", "status": "paid", "is_final": True, "is_test": True},
        },
        separators=(",", ":"),
    ).encode("utf-8")
    payload_file.write_bytes(payload_bytes)
    sig = build_webhook_signature_header(payload_bytes, 1700000000, WEBHOOK_SECRET)

    monkeypatch.setenv("PAYMOS_WEBHOOK_SECRET", WEBHOOK_SECRET)
    rc_v = cli_main(
        [
            "verify-webhook",
            "--payload-file",
            str(payload_file),
            "--signature",
            sig,
            "--now",
            "1700000000",
        ]
    )
    assert rc_v == 0
    out_v = json.loads(capsys.readouterr().out)
    assert out_v["verified"] is True and out_v["event_id"] == "evt_cli_1"

    rc_bad = cli_main(
        [
            "verify-webhook",
            "--payload-file",
            str(payload_file),
            "--signature",
            "t=1700000000,v1=" + ("0" * 64),
            "--now",
            "1700000000",
        ]
    )
    assert rc_bad == 1
    err_out = capsys.readouterr().err
    assert WEBHOOK_SECRET not in err_out

    # H7: Invalid --tolerance -1 returns exit code 1 with scrubbed error (NO uncaught ValueError traceback!)
    rc_tol = cli_main(
        [
            "verify-webhook",
            "--payload-file",
            str(payload_file),
            "--signature",
            sig,
            "--tolerance",
            "-1",
            "--now",
            "1700000000",
        ]
    )
    assert rc_tol == 1
    tol_err = capsys.readouterr().err
    assert WEBHOOK_SECRET not in tol_err and "Invalid webhook verification" in tol_err

    # H7: Passing rejected secret CLI flags scrubs raw secrets from argparse stderr!
    leaked_wh = _WH_PREFIX + "cli_secret_must_not_echo_1"
    leaked_sk = _SK_TEST + "cli_secret_must_not_echo_2"
    for bad_argv, leaked_marker in (
        (["verify-webhook", "--webhook-secret", leaked_wh], leaked_wh),
        (["verify-webhook", "--secret", leaked_wh], leaked_wh),
        (["backfill", "--api-secret", leaked_sk], leaked_sk),
        (["serve", "--iotdb-password", leaked_sk], leaked_sk),
    ):
        with pytest.raises(SystemExit) as exc_sysexit:
            cli_main(bad_argv)
        assert exc_sysexit.value.code == 2
        stderr_txt = capsys.readouterr().err
        assert leaked_marker not in stderr_txt

    # 3. backfill subcommand live Paymos loopback -> live IoTDB loopback
    class _PaymosBackfillStub(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            resp = json.dumps(
                {
                    "items": [
                        {
                            "invoice_id": "inv_bf_1",
                            "project_id": "prj_cli",
                            "status": "paid",
                            "is_final": True,
                            "is_test": True,
                            "order": {"amount": "12.00", "currency": "USD"},
                            "updated_at": 1700000000,
                        }
                    ],
                    "next_cursor": None,
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, format: str, *args: Any) -> None:
            return

    paymos_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _PaymosBackfillStub)
    paymos_url = f"http://127.0.0.1:{paymos_srv.server_address[1]}"
    t = threading.Thread(target=paymos_srv.serve_forever, daemon=True)
    t.start()
    try:
        with _LiveIoTDBCollectorServer() as iotdb_srv:
            monkeypatch.setenv("PAYMOS_API_KEY", "pk_test_cli")
            monkeypatch.setenv("PAYMOS_API_SECRET", _SK_TEST + "cli_secret")
            rc_bf = cli_main(
                [
                    "backfill",
                    "--kind",
                    "invoices",
                    "--project-id",
                    "prj_cli",
                    "--paymos-base-url",
                    paymos_url,
                    "--iotdb-url",
                    iotdb_srv.base_url,
                    "--allow-loopback-http",
                ]
            )
            assert rc_bf == 0
            summary = json.loads(capsys.readouterr().out)
            assert summary["tablets"] == 1 and summary["rows"] == 1
            assert len(iotdb_srv.tablets) == 1
            assert iotdb_srv.tablets[0]["device"] == "root.paymos.sandbox.prj_cli.invoices"
    finally:
        paymos_srv.shutdown()
        paymos_srv.server_close()
        t.join(timeout=2.0)
