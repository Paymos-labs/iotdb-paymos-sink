# Changelog

All notable changes to `iotdb-paymos-sink` are documented in this file.

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- Zero-dependency Python 3.10+ Apache IoTDB 1.3+ / 2.0+ time-series telemetry sink (`PaymosIoTDBRestSink`, `PaymosIoTDBSessionSink`, `PaymosIoTDBTabletBuilder`, `IoTDBTablet`).
- Strict environment-partitioned IoTDB Tree-model schemas (`root.paymos.{env}.{project_id}.invoices`, `root.paymos.{env}.{project_id}.channel_deposits`, `root.paymos.{env}.pos_events`) with zero `FLOAT`/`DOUBLE` financial columns and fail-closed path/identifier injection defense.
- Hardened raw-TCP stdlib HTTP/1.1 webhook receiver (`PaymosIoTDBWebhookServer`) with exact pre-body preflight (`405 -> 413 -> 415 -> 400` + `Connection: close`), Slowloris `408` wall-clock timeout, bounded `<= 1 MiB` streaming body reads, `403`-before-replay dual-secret HMAC-SHA256 verification, binary min-heap replay store, monotonic 9-state invoice reconciliation, and transactional `503` lease release.
- Complete Paymos Merchant API v1 client (`PaymosClient`), DNS-pinned SSRF/TLS 1.2+ transport, `O(N)` fail-closed `PaymosRedactor`, RFC 9457 `ProblemDetails`, and `iotdb-paymos-sink` CLI (`schema`, `verify-webhook`, `serve`, `backfill`).
- Full 20/20 Paymos SDK conformance vector verification (`contract.json`).
