"""Tests for Apache IoTDB schema safety, path injection defense, tablet batching, REST v2 sink, and Session sink."""

from __future__ import annotations

import base64
import gzip
import http.server
import json
import socket
import threading
import time
from typing import Any

import pytest

from iotdb_paymos_sink.problem import (
    PaymosIoTDBSinkError,
    PaymosNetworkError,
    PaymosValidationError,
)
from iotdb_paymos_sink.redactor import REDACTED, PaymosRedactor
from iotdb_paymos_sink.sink import (
    IOTDB_INSERT_TABLET_PATH,
    PaymosIoTDBRestSink,
    PaymosIoTDBSessionSink,
    validate_iotdb_base_url,
)
from iotdb_paymos_sink.tablet import (
    CHANNEL_DEPOSIT_SCHEMA,
    FORBIDDEN_FINANCIAL_IOTDB_TYPES,
    INVOICE_SCHEMA,
    POS_EVENT_SCHEMA,
    IoTDBTablet,
    PaymosIoTDBTabletBuilder,
    build_channel_deposits_device_path,
    build_invoices_device_path,
    build_pos_events_device_path,
    describe_iotdb_schemas,
    validate_iotdb_database,
    validate_iotdb_segment,
)

_SK_LIVE = "sk_" + "live_"
_SK_TEST = "sk_" + "test_"


class _IoTDBRestStubServer:
    def __init__(self, handler_fn: Any) -> None:
        self._handler_fn = handler_fn
        self.requests: list[dict[str, Any]] = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                rec = {
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": raw,
                    "json": json.loads(raw.decode("utf-8")) if raw else None,
                }
                parent.requests.append(rec)
                status, hdrs, body = parent._handler_fn(rec)
                if isinstance(body, (dict, list)):
                    body_bytes = json.dumps(body).encode("utf-8")
                elif isinstance(body, str):
                    body_bytes = body.encode("utf-8")
                else:
                    body_bytes = body
                self.send_response(status)
                if not any(k.lower() == "content-type" for k in hdrs):
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body_bytes)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body_bytes)

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _IoTDBRestStubServer:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


def test_iotdb_schemas_zero_float_double_and_strict_path_injection_defense() -> None:
    # Verify ZERO FLOAT or DOUBLE columns in any Paymos IoTDB telemetry schema!
    for schema in (INVOICE_SCHEMA, CHANNEL_DEPOSIT_SCHEMA, POS_EVENT_SCHEMA):
        for _name, dtype in schema:
            assert dtype not in FORBIDDEN_FINANCIAL_IOTDB_TYPES

    desc = describe_iotdb_schemas(environment="live", project_id="prj_shop_01")
    assert desc["devices"]["invoices"]["device_path"] == "root.paymos.live.prj_shop_01.invoices"
    assert desc["devices"]["channel_deposits"]["device_path"] == "root.paymos.live.prj_shop_01.channel_deposits"
    assert desc["devices"]["pos_events"]["device_path"] == "root.paymos.live.pos_events"

    # Environment partitioning live vs sandbox
    assert build_invoices_device_path("prj_1", environment="live") == "root.paymos.live.prj_1.invoices"
    assert build_invoices_device_path("prj_1", environment="sandbox") == "root.paymos.sandbox.prj_1.invoices"
    assert build_channel_deposits_device_path("prj_1", environment="sandbox") == "root.paymos.sandbox.prj_1.channel_deposits"
    assert build_pos_events_device_path(environment="live") == "root.paymos.live.pos_events"

    # Path traversal, backticks, SQL injection, controls, Unicode Bidi, surrogates, pure digits, secrets -> PaymosValidationError!
    malicious_segments = (
        "",
        ".",
        "..",
        "prj.evil",
        "prj..evil",
        "prj/evil",
        "prj\\evil",
        "prj`evil",
        "`prj_1`",
        "prj;DROP",
        "prj--comment",
        "prj/*comment*/",
        "prj'OR'1",
        'prj"OR"1',
        "prj evil",
        "prj\x00evil",
        "prj\x1b[31m",
        "prj\u202eevil",
        "prj\ud800evil",
        "123456",
        "root",
        "DROP",
        "SELECT",
        _SK_LIVE + "secret_seg",
    )
    for bad in malicious_segments:
        with pytest.raises(PaymosValidationError):
            validate_iotdb_segment(bad, field_name="project_id")
        with pytest.raises(PaymosValidationError):
            validate_iotdb_database(bad)

    # IoTDBTablet directly forbids FLOAT / DOUBLE data types and Python float cells!
    with pytest.raises(PaymosValidationError):
        IoTDBTablet(
            device="root.paymos.live.prj_1.invoices",
            timestamps=(1700000000000,),
            measurements=("order_amount",),
            data_types=("DOUBLE",),
            values=((10.5,),),
        )
    with pytest.raises(PaymosValidationError):
        IoTDBTablet(
            device="root.paymos.live.prj_1.invoices",
            timestamps=(1700000000000,),
            measurements=("order_amount",),
            data_types=("TEXT",),
            values=((10.5,),),
        )

    # H5: IoTDBTablet rejects reserved SQL measurement names, secret-prefixed measurements,
    # and control chars / ANSI / Unicode Bidi / raw secrets inside TEXT/STRING cells!
    for bad_meas in ("select", "drop", "root", "where", _SK_TEST + "meas"):
        with pytest.raises(PaymosValidationError):
            IoTDBTablet(
                device="root.paymos.live.prj_1.invoices",
                timestamps=(1700000000000,),
                measurements=(bad_meas,),
                data_types=("TEXT",),
                values=(("ok",),),
            )
    for bad_cell in (
        "line1\nline2",
        "ansi\x1b[31mred",
        "bidi\u202eoverride",
        "nul\x00byte",
        "raw " + _SK_LIVE + "SECRET99",
    ):
        with pytest.raises(PaymosValidationError):
            IoTDBTablet(
                device="root.paymos.live.prj_1.invoices",
                timestamps=(1700000000000,),
                measurements=("note",),
                data_types=("TEXT",),
                values=((bad_cell,),),
            )


def test_tablet_builder_xaut_gold_backed_channel_deposits_reconciler_and_batch_chunking() -> None:
    secret_marker = _SK_TEST + "redact_me_99"
    builder = PaymosIoTDBTabletBuilder(
        database="paymos",
        max_batch_rows=2,
        max_payload_bytes=16_384,
        redactor=PaymosRedactor([secret_marker]),
    )

    # 1. XAUT gold-backed invoice on ERC20 -> asset_kind MUST be "gold_backed", NEVER "stablecoin"!
    res_xaut = builder.add_invoice(
        {
            "invoice_id": "inv_xaut_1",
            "project_id": "prj_gold",
            "status": "paid",
            "is_final": True,
            "is_test": False,
            "order": {"amount": "1.250000", "currency": "XAUT"},
            "payment": {
                "currency": "XAUT",
                "network": "ERC20",
                "chain_id": 1,
                "expected": "1.250000",
                "received": "1.250000",
                "fee": "0.012500",
                "net": "1.237500",
            },
            "updated_at": 1700000100,
            "expires_at": 1700000500,
        }
    )
    assert res_xaut.enqueued and res_xaut.device == "root.paymos.live.prj_gold.invoices"

    # 2. Stale out-of-order confirming event for finalized inv_xaut_1 MUST be suppressed!
    res_stale = builder.add_invoice(
        {
            "invoice_id": "inv_xaut_1",
            "project_id": "prj_gold",
            "status": "confirming",
            "is_final": False,
            "is_test": False,
            "updated_at": 1700000050,
            "expires_at": 1700000500,
        }
    )
    assert not res_stale.enqueued

    # 3. Channel deposits: NEAR/SUI deposit-only MUST be rejected, float amount rejected, wrong is_final rejected!
    with pytest.raises(PaymosValidationError):
        builder.add_channel_deposit(
            {
                "id": "dep_near",
                "project_id": "prj_gold",
                "is_test": False,
                "network": "NEAR",
                "currency": "USDT",
                "amount": "10.00",
                "status": "confirmed",
                "is_final": True,
            }
        )
    with pytest.raises(PaymosValidationError):
        builder.add_channel_deposit(
            {
                "id": "dep_sui",
                "project_id": "prj_gold",
                "is_test": False,
                "network": "SUI",
                "currency": "USDC",
                "amount": "10.00",
                "status": "confirmed",
                "is_final": True,
            }
        )
    with pytest.raises(PaymosValidationError):
        builder.add_channel_deposit(
            {
                "id": "dep_flt",
                "project_id": "prj_gold",
                "is_test": False,
                "network": "TRC20",
                "currency": "USDT",
                "amount": 10.5,
                "status": "confirmed",
                "is_final": True,
            }
        )
    with pytest.raises(PaymosValidationError):
        builder.add_channel_deposit(
            {
                "id": "dep_bad_f",
                "project_id": "prj_gold",
                "is_test": False,
                "network": "TRC20",
                "currency": "USDT",
                "amount": "10.00",
                "status": "reorged",
                "is_final": True,
            }
        )
    # Testnet chain_id -3 rejected on live deposit!
    with pytest.raises(PaymosValidationError):
        builder.add_channel_deposit(
            {
                "id": "dep_bad_cid",
                "project_id": "prj_gold",
                "is_test": False,
                "network": "TON",
                "chain_id": -3,
                "currency": "USDT",
                "amount": "10.00",
                "status": "confirmed",
                "is_final": True,
            }
        )

    # 3 valid sandbox TON deposits -> splits into 2 tablets (max_batch_rows=2), scrubs secrets in blocked_reason!
    for i in range(3):
        builder.add_channel_deposit(
            {
                "id": f"dep_ton_{i}",
                "payment_channel_id": "pch_1",
                "project_id": "prj_gold",
                "is_test": True,
                "network": "TON",
                "chain_id": -3,
                "currency": "USDT",
                "amount": f"{10 + i}.250000",
                "status": "confirmed" if i != 1 else "reorged",
                "is_final": i != 1,
                "tx_hash": f"0xabc{i}",
                "blocked_reason": f"hold {secret_marker}",
                "confirmed_at": 1700000200 + i,
            }
        )

    tablets = builder.build_tablets()
    inv_tablets = [t for t in tablets if t.device.endswith(".invoices")]
    dep_tablets = [t for t in tablets if t.device.endswith(".channel_deposits")]
    assert len(inv_tablets) == 1
    assert len(dep_tablets) == 2
    assert [t.row_count for t in dep_tablets] == [2, 1]

    # Inspect column-major REST v2 payload on XAUT invoice tablet
    inv_payload = inv_tablets[0].to_rest_v2_payload()
    assert inv_payload["device"] == "root.paymos.live.prj_gold.invoices"
    m_idx = {m: idx for idx, m in enumerate(inv_payload["measurements"])}
    assert inv_payload["values"][m_idx["asset_kind"]] == ["gold_backed"]
    assert inv_payload["values"][m_idx["payment_fee"]] == ["0.012500"]
    assert inv_payload["values"][m_idx["payment_net"]] == ["1.237500"]
    assert inv_payload["values"][m_idx["chain_id"]] == [1]

    # Inspect secret scrubbing on channel_deposits tablet
    dep_json = dep_tablets[0].to_rest_v2_json()
    assert secret_marker not in dep_json
    assert REDACTED in dep_json
    assert dep_tablets[0].device == "root.paymos.sandbox.prj_gold.channel_deposits"

    # H2: Payment Channel deposit finality tracking in PaymosIoTDBTabletBuilder!
    # confirming <-> reorged -> confirmed allowed; post-confirmed reorged/confirming suppressed; live vs sandbox isolated!
    fin_builder = PaymosIoTDBTabletBuilder(database="paymos", default_project_id="prj_fin")
    base_dep = {
        "id": "dep_fin_1",
        "is_test": False,
        "network": "TRC20",
        "chain_id": 728126428,
        "currency": "USDT",
        "amount": "25.00",
    }
    assert fin_builder.add_channel_deposit({**base_dep, "status": "confirming", "is_final": False}, timestamp_ms=1000).enqueued
    assert fin_builder.add_channel_deposit({**base_dep, "status": "reorged", "is_final": False}, timestamp_ms=2000).enqueued
    assert fin_builder.add_channel_deposit({**base_dep, "status": "confirming", "is_final": False}, timestamp_ms=3000).enqueued
    assert fin_builder.add_channel_deposit({**base_dep, "status": "confirmed", "is_final": True}, timestamp_ms=4000).enqueued

    # Post-confirmed reorged / confirming / duplicate confirmed MUST be suppressed!
    sup_reorg = fin_builder.add_channel_deposit({**base_dep, "status": "reorged", "is_final": False}, timestamp_ms=5000)
    sup_conf = fin_builder.add_channel_deposit({**base_dep, "status": "confirming", "is_final": False}, timestamp_ms=6000)
    assert not sup_reorg.enqueued and sup_reorg.reason == "deposit_already_confirmed"
    assert not sup_conf.enqueued and sup_conf.reason == "deposit_already_confirmed"
    assert fin_builder.pending_rows == 4

    # Same deposit_id in sandbox is isolated and still enqueues cleanly!
    sb_res = fin_builder.add_channel_deposit(
        {**base_dep, "is_test": True, "status": "confirming", "is_final": False},
        timestamp_ms=7000,
    )
    assert sb_res.enqueued and sb_res.device == "root.paymos.sandbox.prj_fin.channel_deposits"

    # L1: Numeric gross/fee/net rejected EVEN when valid string amount is also supplied!
    for bad_extra in ({"gross": 25.0}, {"fee": 0.5}, {"net": 24.5}):
        with pytest.raises(PaymosValidationError):
            fin_builder.add_channel_deposit(
                {**base_dep, "id": "dep_l1_bad", "status": "confirmed", "is_final": True, **bad_extra}
            )


def test_rest_v2_sink_live_loopback_ssrf_auth_scrubbing_and_error_handling(monkeypatch: pytest.MonkeyPatch) -> None:
    # Default allow_loopback_http=False MUST reject http:// and loopback origins!
    for bad_url in (
        "http://127.0.0.1:18080",
        "https://127.0.0.1:18080",
        "https://localhost:18080",
        "https://[::1]:18080",
        "http://iotdb.example.com:18080",
        "https://[1.1.1.1]:18080",
        "https://[127.0.0.1]:18080",
        "https://192.88.99.1:18080",
        "https://[2001:db8::1]:18080",
        "https://user:pass@iotdb.example.com:18080",
    ):
        with pytest.raises(PaymosValidationError):
            validate_iotdb_base_url(bad_url, allow_loopback_http=False)

    # DNS pinning blocks private resolution on public https:// origin
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 18080))],
    )
    pub_sink = PaymosIoTDBRestSink("https://iotdb.example.com:18080", username="root", password="secret_pw_xyz")
    assert "secret_pw_xyz" not in repr(pub_sink)
    tablet = IoTDBTablet(
        device="root.paymos.live.prj_1.pos_events",
        timestamps=(1700000000000,),
        measurements=("event_id", "applied"),
        data_types=("TEXT", "BOOLEAN"),
        values=(("evt_1",), (True,)),
    )
    with pytest.raises(PaymosNetworkError) as exc_ssrf:
        pub_sink.write_tablet(tablet)
    assert exc_ssrf.value.code == "ssrf_blocked"
    monkeypatch.undo()

    # Live loopback IoTDB REST v2 mock server (ignores HTTP_PROXY, checks Basic auth, non-200 code, redirect, bomb, slowloris)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    mode = {"case": "ok"}

    def iotdb_handler(req: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
        c = mode["case"]
        if c == "redirect":
            return 302, {"Location": "http://169.254.169.254/"}, ""
        if c == "iotdb_err":
            return 200, {}, {"code": 500, "message": "IoTDB internal failure secret_pw_xyz"}
        if c == "bomb":
            return 200, {"Content-Encoding": "gzip"}, gzip.compress(b"Z" * 40_000)
        if c == "slow":
            time.sleep(0.35)
            return 200, {}, {"code": 200, "message": "SUCCESS_STATUS"}
        return 200, {}, {"code": 200, "message": "SUCCESS_STATUS"}

    with _IoTDBRestStubServer(iotdb_handler) as srv:
        sink = PaymosIoTDBRestSink(
            srv.base_url,
            username="root",
            password="secret_pw_xyz",
            allow_loopback_http=True,
            timeout=0.15,
            max_response_bytes=8192,
        )
        res = sink.write_tablet(tablet)
        assert res.transport == "rest_v2" and res.row_count == 1 and res.iotdb_code == 200
        req0 = srv.requests[0]
        assert req0["path"] == IOTDB_INSERT_TABLET_PATH
        expected_b64 = base64.b64encode(b"root:secret_pw_xyz").decode("ascii")
        assert req0["headers"]["authorization"] == f"Basic {expected_b64}"
        assert req0["json"]["data_types"] == ["TEXT", "BOOLEAN"]
        assert req0["json"]["values"] == [["evt_1"], [True]]

        # Non-200 IoTDB JSON code raises scrubbed PaymosIoTDBSinkError without leaking password!
        mode["case"] = "iotdb_err"
        with pytest.raises(PaymosIoTDBSinkError) as exc_iot:
            sink.write_tablet(tablet)
        assert "secret_pw_xyz" not in str(exc_iot.value)
        assert exc_iot.value.code == "iotdb_insert_failed"

        mode["case"] = "redirect"
        with pytest.raises(PaymosNetworkError) as exc_r:
            sink.write_tablet(tablet)
        assert exc_r.value.code == "redirect_refused"

        mode["case"] = "bomb"
        with pytest.raises(PaymosNetworkError) as exc_b:
            sink.write_tablet(tablet)
        assert exc_b.value.code == "response_too_large"

        mode["case"] = "slow"
        with pytest.raises(PaymosNetworkError) as exc_s:
            sink.write_tablet(tablet)
        assert exc_s.value.code == "request_timeout"

        # Bearer token auth path: sent cleanly and NEVER leaked in errors or __repr__
        mode["case"] = "ok"
        bearer_tok = "iotdb_bearer_secret_token_99"
        bearer_sink = PaymosIoTDBRestSink(
            srv.base_url,
            bearer_token=bearer_tok,
            allow_loopback_http=True,
        )
        assert bearer_tok not in repr(bearer_sink)
        res_b = bearer_sink.write_tablet(tablet)
        assert res_b.iotdb_code == 200
        assert srv.requests[-1]["headers"]["authorization"].endswith(f" {bearer_tok}")

        mode["case"] = "iotdb_err"
        with pytest.raises(PaymosIoTDBSinkError) as exc_be:
            bearer_sink.write_tablet(tablet)
        assert bearer_tok not in str(exc_be.value)


def test_session_sink_row_major_transposition_record_fallback_and_import_error() -> None:
    tablet = IoTDBTablet(
        device="root.paymos.live.prj_1.invoices",
        timestamps=(1700000000000, 1700000005000),
        measurements=("invoice_id", "is_final", "chain_id"),
        data_types=("TEXT", "BOOLEAN", "INT64"),
        values=(("inv_1", "inv_2"), (False, True), (728126428, -239)),
    )

    # 1. Duck-typed insert_tablet verifies row-major transposition for native apache-iotdb Tablet
    captured_tablets: list[dict[str, Any]] = []

    class _FakeTabletSession:
        def insert_tablet(self, native_tablet: Any) -> None:
            captured_tablets.append(native_tablet)

    sess_sink = PaymosIoTDBSessionSink(
        session=_FakeTabletSession(),
        tablet_factory=lambda dev, ms, dts, rows, tss: {
            "device": dev,
            "measurements": ms,
            "data_types": dts,
            "rows": rows,
            "timestamps": tss,
        },
        datatype_resolver=lambda name: f"TS.{name}",
    )
    res_t = sess_sink.write_tablet(tablet)
    assert res_t.transport == "session_tablet" and res_t.row_count == 2
    assert captured_tablets[0]["rows"] == [
        ["inv_1", False, 728126428],
        ["inv_2", True, -239],
    ]
    assert captured_tablets[0]["data_types"] == ["TS.TEXT", "TS.BOOLEAN", "TS.INT64"]

    # 2. Duck-typed insert_record fallback when session only provides insert_record
    captured_records: list[tuple[Any, ...]] = []

    class _FakeRecordSession:
        def insert_record(self, dev: str, ts: int, ms: list[str], dts: list[Any], vals: list[Any]) -> None:
            captured_records.append((dev, ts, ms, dts, vals))

    rec_sink = PaymosIoTDBSessionSink(session=_FakeRecordSession(), datatype_resolver=lambda n: n)
    res_r = rec_sink.write_tablet(tablet)
    assert res_r.transport == "session_record" and len(captured_records) == 2
    assert captured_records[1][4] == ["inv_2", True, -239]

    # 3. Failing session scrubs credentials & raw exception text
    class _BrokenSession:
        def insert_record(self, *args: Any) -> None:
            raise RuntimeError("thrift error secret_sess_pw_99")

    broken_sink = PaymosIoTDBSessionSink(session=_BrokenSession(), password="secret_sess_pw_99")
    with pytest.raises(PaymosIoTDBSinkError) as exc_sess:
        broken_sink.write_tablet(tablet)
    assert "secret_sess_pw_99" not in str(exc_sess.value)

    # 4. Constructing without apache-iotdb installed raises clear ImportError pointing to [iotdb] extra
    with pytest.raises(ImportError, match="iotdb-paymos-sink\\[iotdb\\]"):
        PaymosIoTDBSessionSink(host="127.0.0.1", port=6667, username="root", password="pw")
