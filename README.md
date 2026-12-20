# iotdb-paymos-sink

Production-grade, zero-dependency Python 3.10+ [Apache IoTDB](https://iotdb.apache.org/) 1.3+ / 2.0+ time-series telemetry sink and hardened webhook receiver for [Paymos](https://paymos.io) Merchant API v1.

- **Zero required runtime dependencies:** Core library, IoTDB REST API v2 tablet sink, SSRF-hardened Paymos API client, webhook verifier, raw-TCP HTTP/1.1 webhook receiver, and `iotdb-paymos-sink` CLI run purely on Python 3.10+ stdlib.
- **Dual Apache IoTDB transports:**
  - `PaymosIoTDBRestSink`: posts column-major tablets to Apache IoTDB REST API v2 (`POST /rest/v2/insertTablet`) over DNS-pinned SSRF-hardened HTTPS (with explicit `allow_loopback_http=True` opt-in for local loopback development).
  - `PaymosIoTDBSessionSink`: adapts official `apache-iotdb` `Session` (`insert_tablet` / `insert_aligned_tablet` with row-major `Tablet` transposition, plus `insert_record` fallback) via optional extra `iotdb-paymos-sink[iotdb]`.
- **Exact financial telemetry without floating-point drift:** Every monetary column (`order_amount`, `payment_expected`, `payment_received`, `payment_fee`, `payment_net`, deposit `amount`) is written strictly as an exact canonical decimal `TEXT` measurement — zero `FLOAT` or `DOUBLE` financial columns.
- **Strict environment isolation & monotonic reconciliation:** Device paths partition `live` vs `sandbox` strictly (`root.paymos.{env}.{project_id}.invoices`, `root.paymos.{env}.{project_id}.channel_deposits`, `root.paymos.{env}.pos_events`), and the 9-state `PaymosInvoiceReconciler` prevents stale out-of-order webhooks from overwriting finalized invoice states.

## Installation

Install the zero-dependency core (includes IoTDB REST API v2 sink, Paymos API client, webhook receiver, and CLI):

```bash
pip install iotdb-paymos-sink
```

Or include the optional official `apache-iotdb` native Session driver:

```bash
pip install "iotdb-paymos-sink[iotdb]"
```

## Time-Series Device Schema

All device paths validate every segment strictly against IoTDB path traversal, backticks, SQL injection tokens, control characters, Unicode Bidi overrides, lone surrogates, and credential prefixes.

### 1. Invoices — `root.paymos.{env}.{project_id}.invoices`

| Measurement | IoTDB Type | Notes |
| --- | --- | --- |
| `invoice_id` | `TEXT` | Paymos invoice identifier |
| `status` | `TEXT` | One of the 9 canonical lowercase invoice wire statuses |
| `is_final` | `BOOLEAN` | `true` strictly on `paid`, `paid_over`, `underpaid`, `expired`, `cancelled` |
| `order_amount` | `TEXT` | Exact canonical decimal string (never `FLOAT`/`DOUBLE`) |
| `order_currency` | `TEXT` | 45 ISO 4217 fiats or 5 supported crypto assets |
| `payment_currency` | `TEXT` | `USDT`, `USDC`, `USD1`, `DAI`, or `XAUT` |
| `payment_network` | `TEXT` | One of the 13 supported mainnet deposit networks |
| `chain_id` | `INT64` | Signed chain ID (`TRC20=728126428`, `SOL=-2`, `TON=-239`, `NEAR=-15`, `SUI=-21`, `TON_TESTNET=-3` sandbox-only) |
| `payment_expected` | `TEXT` | Exact crypto decimal string (up to 18dp) |
| `payment_received` | `TEXT` | Exact crypto decimal string (up to 18dp) |
| `payment_fee` | `TEXT` | Exact crypto decimal string |
| `payment_net` | `TEXT` | Exact crypto decimal string |
| `asset_kind` | `TEXT` | `"stablecoin"` for `USDT`/`USDC`/`USD1`/`DAI`; `"gold_backed"` for `XAUT` (`ERC20`-only); `"fiat"` for fiat |
| `paid_late` | `BOOLEAN` | Strictly `true` only on final `expired`/`underpaid` late payments |
| `paid_late_at` | `INT64` | Unix epoch seconds (`>= expires_at`) |
| `expires_at` | `INT64` | Immutable invoice expiration Unix epoch seconds |

### 2. Payment Channel Deposits — `root.paymos.{env}.{project_id}.channel_deposits`

Enforces the 11 Payment Channel networks (rejecting deposit-only `NEAR` and `SUI`), signed `INT64` `chain_id`, exact `TEXT` decimal `amount`, and strict `is_final == (status == "confirmed")`.

| Measurement | IoTDB Type | Notes |
| --- | --- | --- |
| `deposit_id` | `TEXT` | Payment channel deposit ID |
| `payment_channel_id` | `TEXT` | Parent Payment Channel ID |
| `currency` | `TEXT` | Supported crypto asset |
| `asset_kind` | `TEXT` | `"stablecoin"` or `"gold_backed"` (`XAUT` on `ERC20`) |
| `network` | `TEXT` | One of the 11 Payment Channel networks |
| `chain_id` | `INT64` | Signed 64-bit chain ID coupled to `network` and `env` |
| `amount` | `TEXT` | Exact decimal string (never float) |
| `status` | `TEXT` | `confirming`, `reorged`, or `confirmed` |
| `is_final` | `BOOLEAN` | Strictly `true` iff `status == "confirmed"` |
| `tx_hash` | `TEXT` | Scrubbed on-chain transaction hash |
| `blocked_reason` | `TEXT` | Scrubbed feed block reason when present |

### 3. POS & Webhook Telemetry — `root.paymos.{env}.pos_events`

| Measurement | IoTDB Type | Notes |
| --- | --- | --- |
| `event_id` | `TEXT` | Paymos webhook event identifier |
| `event_type` | `TEXT` | One of the 18 canonical Paymos webhook event types |
| `occurred_at_ms` | `INT64` | Event timestamp in epoch milliseconds |
| `is_test` | `BOOLEAN` | Strict sandbox/live environment marker |
| `applied` | `BOOLEAN` | Whether monotonic reconciliation applied the event |
| `reconcile_reason` | `TEXT` | Scrubbed reconciliation outcome reason |

## Quick Start

### Stream Paymos Webhooks into Apache IoTDB (REST API v2)

```python
import os
from iotdb_paymos_sink import PaymosIoTDBRestSink, PaymosIoTDBWebhookServer

sink = PaymosIoTDBRestSink(
    os.environ["IOTDB_BASE_URL"],  # e.g. "https://iotdb.example.com:18080"
    username=os.environ.get("IOTDB_USERNAME"),
    password=os.environ.get("IOTDB_PASSWORD"),
)

with PaymosIoTDBWebhookServer(
    webhook_secret=os.environ["PAYMOS_WEBHOOK_SECRET"],
    previous_webhook_secret=os.environ.get("PAYMOS_WEBHOOK_PREVIOUS_SECRET"),
    sink=sink,
    host="127.0.0.1",
    port=8088,
    environment="live",
    default_project_id="prj_shop_01",
) as server:
    server.serve_forever()
```

### Batch Tablets via `PaymosIoTDBTabletBuilder` or Native `apache-iotdb` Session

```python
from iotdb_paymos_sink import (
    PaymosIoTDBSessionSink,
    PaymosIoTDBTabletBuilder,
)

builder = PaymosIoTDBTabletBuilder(
    database="paymos",
    default_environment="live",
    default_project_id="prj_shop_01",
    max_batch_rows=500,
    max_payload_bytes=524_288,
)
builder.add_invoice(
    {
        "invoice_id": "inv_demo_01",
        "status": "paid",
        "is_final": True,
        "is_test": False,
        "order": {"amount": "100.00", "currency": "USD"},
        "payment": {
            "currency": "USDT",
            "network": "TRC20",
            "chain_id": 728126428,
            "expected": "100.000000",
            "received": "100.000000",
            "fee": "1.000000",
            "net": "99.000000",
        },
        "updated_at": 1700000100,
        "expires_at": 1700000500,
    }
)

# Flush via official apache-iotdb Session (requires pip install "iotdb-paymos-sink[iotdb]")
with PaymosIoTDBSessionSink(
    host="iotdb.example.com",
    port=6667,
    username="root",
    password="change-me",
    open_session=True,
) as session_sink:
    builder.flush_to(session_sink)
```

### CLI Usage

All secrets are supplied strictly through environment variables (`PAYMOS_WEBHOOK_SECRET`, `PAYMOS_WEBHOOK_PREVIOUS_SECRET`, `PAYMOS_API_KEY`, `PAYMOS_API_SECRET`, `IOTDB_PASSWORD`, `IOTDB_BEARER_TOKEN`) and never via command-line flags:

```bash
# Inspect canonical Apache IoTDB schemas
iotdb-paymos-sink schema --env live --project-id prj_shop_01

# Verify an offline webhook payload (reads PAYMOS_WEBHOOK_SECRET from environment)
PAYMOS_WEBHOOK_SECRET="..." iotdb-paymos-sink verify-webhook \
    --payload-file webhook.json \
    --signature "t=1700000000,v1=..."

# Backfill invoices or payment-channel deposits into IoTDB (reads credentials from environment)
PAYMOS_API_KEY="..." PAYMOS_API_SECRET="..." IOTDB_BASE_URL="https://iotdb.example.com:18080" \
    IOTDB_USERNAME="root" IOTDB_PASSWORD="..." \
    iotdb-paymos-sink backfill --kind invoices --project-id prj_shop_01

# Start the hardened HTTP/1.1 webhook receiver (reads secrets from environment)
PAYMOS_WEBHOOK_SECRET="..." IOTDB_BASE_URL="https://iotdb.example.com:18080" \
    IOTDB_USERNAME="root" IOTDB_PASSWORD="..." \
    iotdb-paymos-sink serve --host 127.0.0.1 --port 8088 --env live --project-id prj_shop_01
```

## Documentation & Standards

- [Paymos Documentation](https://paymos.io/docs/overview)
- [Paymos Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Apache IoTDB Documentation](https://iotdb.apache.org/)
- [Security Policy](SECURITY.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
