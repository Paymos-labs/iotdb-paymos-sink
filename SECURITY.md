# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@paymos.io** rather than opening a public GitHub issue.

Include a minimal reproduction, affected version, and expected vs. observed behavior. Paymos Labs acknowledges reports promptly and coordinates fixes before public disclosure.

## Security Architecture & Invariants

`iotdb-paymos-sink` enforces fail-closed security controls across its Apache IoTDB telemetry sink, raw-TCP webhook receiver, Merchant API client, and `O(N)` secret redactor:

1. **Apache IoTDB Path & Schema Injection Defense (`tablet.py`, `sink.py`):**
   - Strictly validates every database, environment, project, and device segment against IoTDB path traversal (`.`, `..`, `/`, `\`), backtick injection (`` ` ``), SQL injection syntax (`;`, `--`, `/*`, quotes), reserved SQL keywords, C0/C1 control characters, Unicode Bidi/LS/PS controls, lone UTF-16 surrogates, and credential prefixes.
   - Prohibits `FLOAT` and `DOUBLE` financial measurements; every monetary column is written strictly as an exact canonical decimal `TEXT` string.
   - Partitions `live` and `sandbox` time series under separate root paths (`root.paymos.live.*` vs `root.paymos.sandbox.*`) and enforces `PaymosInvoiceReconciler` monotonicity so stale events never overwrite finalized invoice states.

2. **SSRF-Hardened DNS-Pinned Transport (`ssrf.py`, `sink.py`, `client.py`):**
   - Both `PaymosClient` (pinned strictly to `https://api.paymos.io`) and `PaymosIoTDBRestSink` enforce HTTPS over TLS 1.2+ (`CERT_REQUIRED`, `check_hostname=True`, SNI) with explicit `allow_loopback_http=False` default, zero redirects, and unconditionally ignored `HTTP_PROXY` / `HTTPS_PROXY` environment variables.
   - DNS is resolved once per attempt; every candidate IP is validated before connecting directly to the pinned IP (IPv6 allowlist-first inside `2000::/3` minus 9 IANA special subranges; full IPv4 denylist including `192.88.99.0/24`; IPv6 `%` zone IDs and bracketed IPv4 literals rejected).
   - Monotonic wall-clock Slowloris deadline sockets and `<= 1 MiB` raw + decompressed response caps protect against slow-read and decompression-bomb attacks.
   - Basic and bearer authentication credentials are scrubbed from all errors, logs, and object representations.

3. **Raw-TCP Webhook Receiver & Replay Store (`server.py`, `webhook.py`):**
   - Enforces exact pre-body preflight order before reading any body stream: `405` (`Allow: POST`) -> `413` (`Content-Length > 1 MiB`) -> `415` (`Content-Encoding` & `Content-Type`) -> `400` (URL path+query `%XX`/`%00..%1F`/`%7F` and header framing errors), emitting `Connection: close` on every pre-body rejection.
   - Enforces a single monotonic Slowloris wall-clock timeout across request line, headers, and bounded `<= 1 MiB` body reads (`408 Request Timeout`).
   - Performs branchless constant-time dual-secret HMAC-SHA256 `X-Webhook-Signature` verification (`403 Forbidden`) strictly before consulting the thread-safe binary min-heap `InMemoryWebhookReplayStore`.
   - Any failing sink write or user callback leaves reconciler state uncommitted, releases the replay lease, and returns scrubbed RFC 9457 `503 Service Unavailable` with `Retry-After: 5`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.

4. **Strictly `O(N)` Fail-Closed Secret Redactor (`redactor.py`):**
   - Linear-time nested SGR/CSI collapsing (20,000+ depth, fail-closed past 65,536), embedded 2-byte ESC/nF handling, re-fused 2-byte ESC finals across non-SGR CSI/OSC/DCS/APC/PM/SOS/nF, and VT500-aborted control string scrubbing.
   - Header-boundary credential tracker with Zero-FP on `WWW-Authenticate` challenges, prose, and JSON sibling fields; cycle-safe `O(V + E)` `redact_object` preserving the exact domain key `"tokens"` while scrubbing `"token"` and `*_tokens`.
