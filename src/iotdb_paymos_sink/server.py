"""Zero-dependency pure-Python stdlib HTTP/1.1 webhook receiver for Apache IoTDB telemetry.

Security invariants:
- Raw TCP HTTP/1.1 framing parser enforcing a single monotonic wall-clock ``read_timeout``
  across request line, headers, and body (Slowloris attacks immediately receive RFC 9457
  ``408 Request Timeout`` with ``Connection: close``).
- Exact pre-body preflight order BEFORE reading any body stream:
  ``405`` (``Allow: POST``) -> ``413`` -> ``415`` (``Content-Encoding`` & ``Content-Type``)
  -> ``400`` (URL path+query ``%ZZ`` / ``%00..%1F`` / ``%7F``, header syntax, ``CL+TE``,
  invalid ``TE`` / ``CL``, forbidden signature aliases, duplicate ``X-Webhook-Signature``),
  emitting ``Connection: close`` on EVERY pre-body rejection.
- Bounded ``<= 1 MiB`` streaming body read (fixed ``Content-Length`` or strict RFC 9112
  ``Transfer-Encoding: chunked``).
- Constant-time dual-secret HMAC-SHA256 verification (``403``) strictly BEFORE consulting
  the thread-safe binary min-heap ``InMemoryWebhookReplayStore``.
- Monotonic 9-state ``PaymosInvoiceReconciler`` suppresses ALL IoTDB sink writes whenever
  ``not reconcile_result.applied`` (stale/out-of-order/illegal transitions).
- Transactional error handling: any exception raised by the IoTDB sink or user callback
  (including ``PaymosValidationError`` / ``PaymosStateError``) leaves reconciler state
  unmodified, releases the in-flight replay lease, and returns scrubbed RFC 9457
  ``503 Service Unavailable`` with ``Retry-After: 5``, ``X-Content-Type-Options: nosniff``,
  and ``Cache-Control: no-store``.
"""

from __future__ import annotations

import json
import logging
import re
import socket
import socketserver
import threading
import time
from collections.abc import Callable
from typing import Any

from .catalog import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    HTTP_STATUS_TITLES,
    PAYMENT_CHANNEL_WEBHOOK_EVENTS,
    PROBLEM_CONTENT_TYPE,
)
from .problem import PaymosValidationError, build_problem_details
from .reconciler import PaymosInvoiceReconciler
from .redactor import PaymosRedactor, contains_control_char
from .sink import IoTDBSinkProtocol
from .tablet import (
    DEFAULT_IOTDB_DATABASE,
    DEFAULT_MAX_BATCH_ROWS,
    DEFAULT_MAX_PAYLOAD_BYTES,
    PaymosDepositFinalityTracker,
    PaymosIoTDBTabletBuilder,
    normalize_environment,
    validate_iotdb_database,
    validate_iotdb_segment,
)
from .webhook import (
    InMemoryWebhookReplayStore,
    WebhookDispatchContext,
    WebhookDispatcher,
    WebhookEvent,
    WebhookHttpResponse,
    is_valid_webhook_url_syntax,
)

__all__ = (
    "DEFAULT_MAX_CONCURRENT_REQUESTS",
    "DEFAULT_READ_TIMEOUT_SECONDS",
    "DEFAULT_WEBHOOK_PATH",
    "MAX_HEADER_COUNT",
    "MAX_HEADER_SECTION_BYTES",
    "MAX_REQUEST_LINE_BYTES",
    "PaymosIoTDBWebhookServer",
)

logger = logging.getLogger(__name__)

DEFAULT_WEBHOOK_PATH = "/webhooks/paymos"
DEFAULT_READ_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_CONCURRENT_REQUESTS = 64
MAX_REQUEST_LINE_BYTES = 4096
MAX_HEADER_SECTION_BYTES = 65_536
MAX_HEADER_COUNT = 128

_CHUNK_SIZE_RE = re.compile(r"^[0-9A-Fa-f]{1,12}\Z", re.ASCII)
_DEPOSIT_EVENT_SET = frozenset(PAYMENT_CHANNEL_WEBHOOK_EVENTS)
_VALID_WEBHOOK_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,255}\Z", re.ASCII)


class _RequestTimeoutError(Exception):
    """Internal sentinel raised when monotonic Slowloris deadline expires."""


class _BadFramingError(Exception):
    """Internal sentinel raised on malformed HTTP/1.1 wire framing."""

    def __init__(self, status: int, code: str, detail: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.detail = detail


class _BoundedDeadlineReader:
    """Raw socket reader enforcing a strict monotonic wall-clock deadline across all reads."""

    def __init__(
        self,
        sock: socket.socket,
        *,
        deadline: float,
        monotonic: Callable[[], float],
    ) -> None:
        self._sock = sock
        self._deadline = deadline
        self._monotonic = monotonic
        self._buf = bytearray()
        self._eof = False

    def _recv_more(self) -> bool:
        if self._eof:
            return False
        rem = self._deadline - self._monotonic()
        if rem <= 0.0:
            raise _RequestTimeoutError()
        self._sock.settimeout(rem)
        try:
            chunk = self._sock.recv(8192)
        except (socket.timeout, TimeoutError) as exc:
            raise _RequestTimeoutError() from exc
        except OSError as exc:
            raise _BadFramingError(400, "connection_error", "Client connection interrupted.") from exc
        if not chunk:
            self._eof = True
            return False
        self._buf.extend(chunk)
        return True

    def read_crlf_line(self, max_bytes: int) -> bytes | None:
        """Read a single ``\\r\\n``-terminated line (excluding CRLF), or ``None`` on clean EOF before data."""
        while True:
            idx_lf = self._buf.find(b"\n")
            if idx_lf != -1:
                if idx_lf == 0 or self._buf[idx_lf - 1] != 13:  # bare LF without CR
                    raise _BadFramingError(400, "invalid_http_framing", "HTTP line must end with CRLF.")
                if idx_lf + 1 > max_bytes:
                    raise _BadFramingError(400, "line_too_long", "HTTP header or request line too long.")
                line = bytes(self._buf[: idx_lf - 1])
                del self._buf[: idx_lf + 1]
                if b"\r" in line:
                    raise _BadFramingError(400, "invalid_http_framing", "Bare CR in HTTP line.")
                return line

            if len(self._buf) > max_bytes:
                raise _BadFramingError(400, "line_too_long", "HTTP header or request line too long.")

            if not self._recv_more():
                if not self._buf:
                    return None
                raise _BadFramingError(400, "incomplete_request", "Incomplete HTTP request before EOF.")

    def read_exact(self, num_bytes: int) -> bytes:
        """Read exactly ``num_bytes`` within the deadline."""
        if num_bytes == 0:
            return b""
        while len(self._buf) < num_bytes:
            if not self._recv_more():
                raise _BadFramingError(
                    400,
                    "content_length_mismatch",
                    "Webhook body ended before declared Content-Length.",
                )
        out = bytes(self._buf[:num_bytes])
        del self._buf[:num_bytes]
        return out

    def read_chunked_body(self, max_bytes: int) -> bytes:
        """Decode RFC 9112 ``Transfer-Encoding: chunked`` strictly capped at ``max_bytes``."""
        chunks: list[bytes] = []
        total = 0
        while True:
            size_line = self.read_crlf_line(128)
            if size_line is None:
                raise _BadFramingError(400, "invalid_chunked_encoding", "Truncated chunked body.")
            try:
                size_str = size_line.decode("ascii")
            except UnicodeDecodeError as exc:
                raise _BadFramingError(
                    400, "invalid_chunked_encoding", "Non-ASCII chunk size header."
                ) from exc
            if _CHUNK_SIZE_RE.fullmatch(size_str) is None:
                raise _BadFramingError(400, "invalid_chunked_encoding", "Malformed chunk size token.")
            chunk_len = int(size_str, 16)
            if chunk_len == 0:
                # Consume final empty trailer line (reject unexpected trailers fail-closed)
                end_line = self.read_crlf_line(128)
                if end_line != b"":
                    raise _BadFramingError(
                        400, "invalid_chunked_encoding", "Unsupported chunked trailer or missing terminator."
                    )
                return b"".join(chunks)
            if total + chunk_len > max_bytes:
                raise _BadFramingError(
                    413,
                    "payload_too_large",
                    f"Webhook payload exceeds maximum allowed size ({max_bytes} bytes).",
                )
            data = self.read_exact(chunk_len)
            crlf = self.read_exact(2)
            if crlf != b"\r\n":
                raise _BadFramingError(400, "invalid_chunked_encoding", "Missing CRLF after chunk data.")
            chunks.append(data)
            total += chunk_len


def _format_http_response(resp: WebhookHttpResponse) -> bytes:
    reason = HTTP_STATUS_TITLES.get(resp.status, "OK" if 200 <= resp.status <= 299 else "Error")
    body_bytes = resp.body.encode("utf-8")
    hdrs: dict[str, str] = {}
    for k, v in resp.headers.items():
        if not contains_control_char(k) and not contains_control_char(v):
            hdrs[k] = v
    hdrs.setdefault("Content-Type", resp.content_type)
    hdrs.setdefault("X-Content-Type-Options", "nosniff")
    hdrs.setdefault("Cache-Control", "no-store")
    hdrs["Content-Length"] = str(len(body_bytes))
    hdrs["Connection"] = "close"

    head_lines = [f"HTTP/1.1 {resp.status} {reason}"]
    for k, v in hdrs.items():
        head_lines.append(f"{k}: {v}")
    head_bytes = ("\r\n".join(head_lines) + "\r\n\r\n").encode("ascii")
    return head_bytes + body_bytes


def _problem_http_response(
    status: int,
    code: str,
    detail: str,
    *,
    instance: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> WebhookHttpResponse:
    problem = build_problem_details(status, code=code, detail=detail, instance=instance)
    hdrs = {
        "Content-Type": PROBLEM_CONTENT_TYPE,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Connection": "close",
    }
    if extra_headers:
        hdrs.update(extra_headers)
    return WebhookHttpResponse(
        status=problem.status,
        headers=hdrs,
        body=problem.to_json(),
        content_type=PROBLEM_CONTENT_TYPE,
    )


def _health_ok_response() -> WebhookHttpResponse:
    body = json.dumps({"status": "ok"}, separators=(",", ":"))
    return WebhookHttpResponse(
        status=200,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
            "Connection": "close",
        },
        body=body,
        content_type="application/json; charset=utf-8",
    )


class _ReusableThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class PaymosIoTDBWebhookServer:
    """Hardened pure-Python stdlib HTTP/1.1 webhook receiver writing Paymos telemetry to Apache IoTDB."""

    def __init__(
        self,
        *,
        webhook_secret: str,
        sink: IoTDBSinkProtocol,
        host: str = "127.0.0.1",
        port: int = 0,
        previous_webhook_secret: str | None = None,
        environment: str | None = None,
        database: str = DEFAULT_IOTDB_DATABASE,
        default_project_id: str | None = None,
        webhook_path: str = DEFAULT_WEBHOOK_PATH,
        tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
        read_timeout: float = DEFAULT_READ_TIMEOUT_SECONDS,
        max_concurrent_requests: int = DEFAULT_MAX_CONCURRENT_REQUESTS,
        max_batch_rows: int = DEFAULT_MAX_BATCH_ROWS,
        max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
        is_aligned: bool = False,
        emit_pos_events: bool = True,
        replay_store: InMemoryWebhookReplayStore | None = None,
        reconciler: PaymosInvoiceReconciler | None = None,
        deposit_tracker: PaymosDepositFinalityTracker | None = None,
        redactor: PaymosRedactor | None = None,
        now_seconds: int | Callable[[], int] | None = None,
        monotonic: Callable[[], float] | None = None,
        on_event: Callable[[WebhookEvent, WebhookDispatchContext], None] | None = None,
    ) -> None:
        if not isinstance(host, str) or not host.strip():
            raise PaymosValidationError(build_problem_details(400, code="invalid_config", detail="host is required."))
        if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
            raise PaymosValidationError(
                build_problem_details(400, code="invalid_config", detail="port must be 0..65535.")
            )
        if not isinstance(sink, IoTDBSinkProtocol) and not hasattr(sink, "write_tablet"):
            raise PaymosValidationError(
                build_problem_details(400, code="invalid_config", detail="sink must implement write_tablet().")
            )
        if not isinstance(webhook_path, str) or _VALID_WEBHOOK_PATH_RE.fullmatch(webhook_path) is None:
            raise PaymosValidationError(
                build_problem_details(400, code="invalid_config", detail="Invalid webhook_path.")
            )
        if isinstance(read_timeout, bool) or not isinstance(read_timeout, (int, float)) or not (0.02 <= float(read_timeout) <= 120.0):
            raise PaymosValidationError(
                build_problem_details(400, code="invalid_config", detail="read_timeout must be 0.02..120.0s.")
            )
        if (
            isinstance(max_concurrent_requests, bool)
            or not isinstance(max_concurrent_requests, int)
            or not (1 <= max_concurrent_requests <= 4096)
        ):
            raise PaymosValidationError(
                build_problem_details(400, code="invalid_config", detail="max_concurrent_requests must be 1..4096.")
            )

        self._database = validate_iotdb_database(database)
        self._environment = normalize_environment(environment=environment) if environment is not None else None
        self._default_project_id = (
            validate_iotdb_segment(default_project_id, field_name="project_id")
            if default_project_id is not None
            else None
        )
        self._sink = sink
        self._host = host.strip()
        self._webhook_path = webhook_path.rstrip("/") or "/"
        self._read_timeout = float(read_timeout)
        self._max_body_bytes = max_body_bytes
        self._max_batch_rows = max_batch_rows
        self._max_payload_bytes = max_payload_bytes
        self._is_aligned = is_aligned
        self._emit_pos_events = bool(emit_pos_events)
        self._reconciler = reconciler if reconciler is not None else PaymosInvoiceReconciler()
        self._deposit_tracker = (
            deposit_tracker if deposit_tracker is not None else PaymosDepositFinalityTracker()
        )
        self._replay_store = replay_store if replay_store is not None else InMemoryWebhookReplayStore()
        self._redactor = redactor if redactor is not None else PaymosRedactor()
        self._monotonic = monotonic or time.monotonic
        self._on_event = on_event
        self._concurrency = threading.BoundedSemaphore(max_concurrent_requests)

        self._dispatcher = WebhookDispatcher(
            webhook_secret=webhook_secret,
            previous_webhook_secret=previous_webhook_secret,
            environment=self._environment,
            tolerance_seconds=tolerance_seconds,
            max_body_bytes=max_body_bytes,
            replay_store=self._replay_store,
            now_seconds=now_seconds,
            get_invoice_state=self._reconciler.get,
            save_invoice_state=None,  # Committed transactionally ONLY after sink write + callback succeed!
            should_apply_deposit=self._check_deposit_finality,
            on_verified_event=self._handle_verified_event,
        )

        parent = self

        class _Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                parent._serve_connection(self.request)

        self._tcp_server = _ReusableThreadingTCPServer((self._host, port), _Handler)
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        addr = self._tcp_server.server_address
        return str(addr[0]), int(addr[1])

    @property
    def port(self) -> int:
        return self.address[1]

    @property
    def base_url(self) -> str:
        h, p = self.address
        host_fmt = f"[{h}]" if ":" in h else h
        return f"http://{host_fmt}:{p}"

    @property
    def webhook_url(self) -> str:
        return f"{self.base_url}{self._webhook_path}"

    @property
    def dispatcher(self) -> WebhookDispatcher:
        return self._dispatcher

    @property
    def reconciler(self) -> PaymosInvoiceReconciler:
        return self._reconciler

    @property
    def deposit_tracker(self) -> PaymosDepositFinalityTracker:
        return self._deposit_tracker

    @property
    def replay_store(self) -> InMemoryWebhookReplayStore:
        return self._replay_store

    def _resolve_deposit_env_and_id(
        self,
        event: WebhookEvent,
        eff_is_test: bool | None,
    ) -> tuple[str, str]:
        env = normalize_environment(is_test=eff_is_test, environment=self._environment)
        raw_dep_id = event.data.get("id") if event.data.get("id") is not None else event.data.get("deposit_id")
        return env, str(raw_dep_id)

    def _check_deposit_finality(
        self,
        event: WebhookEvent,
        eff_is_test: bool | None,
    ) -> tuple[bool, str]:
        env, dep_id = self._resolve_deposit_env_and_id(event, eff_is_test)
        return self._deposit_tracker.can_apply(env, dep_id, event.status)

    def _handle_verified_event(self, event: WebhookEvent, ctx: WebhookDispatchContext) -> None:
        """Transactional sink writer invoked ONLY when ``reconcile_result.applied`` (or non-invoice)."""
        builder = PaymosIoTDBTabletBuilder(
            database=self._database,
            default_environment=self._environment,
            default_project_id=self._default_project_id,
            max_batch_rows=self._max_batch_rows,
            max_payload_bytes=self._max_payload_bytes,
            is_aligned=self._is_aligned,
            redactor=self._redactor,
        )

        if ctx.reconciled_invoice is not None:
            builder.add_invoice(
                ctx.reconciled_invoice,
                timestamp_ms=event.occurred_at * 1000,
                is_test=ctx.is_test,
                project_id=ctx.reconciled_invoice.project_id or self._default_project_id,
                reconcile=False,
            )
        elif event.event_type in _DEPOSIT_EVENT_SET:
            dep_payload: dict[str, Any] = dict(event.data)
            dep_payload["status"] = event.status
            if event.is_final is not None:
                dep_payload["is_final"] = event.is_final
            dep_payload.setdefault("occurred_at", event.occurred_at)
            builder.add_channel_deposit(
                dep_payload,
                timestamp_ms=event.occurred_at * 1000,
                is_test=ctx.is_test,
                project_id=dep_payload.get("project_id") or self._default_project_id,
                track_finality=False,
            )

        if self._emit_pos_events:
            reason = ctx.reconcile_result.reason if ctx.reconcile_result is not None else "applied"
            builder.add_pos_event(
                event,
                applied=True,
                reconcile_reason=reason,
                timestamp_ms=event.occurred_at * 1000,
                is_test=ctx.is_test,
            )

        tablets = builder.build_tablets()
        for tablet in tablets:
            self._sink.write_tablet(tablet)

        if self._on_event is not None:
            self._on_event(event, ctx)

        # Commit reconciled invoice state or deposit finality ONLY after all IoTDB writes & callbacks succeed!
        if ctx.reconciled_invoice is not None:
            self._reconciler.put(ctx.reconciled_invoice)
        elif event.event_type in _DEPOSIT_EVENT_SET:
            dep_env, dep_id = self._resolve_deposit_env_and_id(event, ctx.is_test)
            self._deposit_tracker.record(dep_env, dep_id, event.status)

    def _serve_connection(self, conn: socket.socket) -> None:
        acquired = self._concurrency.acquire(blocking=False)
        if not acquired:
            resp = _problem_http_response(
                503,
                "server_busy",
                "Webhook server concurrency capacity temporarily exhausted.",
                extra_headers={"Retry-After": "5"},
            )
            self._write_response_safe(conn, resp)
            return

        try:
            resp = self._process_single_http_request(conn)
            self._write_response_safe(conn, resp)
        except Exception:
            logger.error("Unexpected error while handling webhook TCP connection")
            err = _problem_http_response(
                503,
                "webhook_handler_unavailable",
                "Webhook event processing is temporarily unavailable.",
                extra_headers={"Retry-After": "5"},
            )
            self._write_response_safe(conn, err)
        finally:
            self._concurrency.release()

    def _process_single_http_request(self, conn: socket.socket) -> WebhookHttpResponse:
        deadline = self._monotonic() + self._read_timeout
        reader = _BoundedDeadlineReader(conn, deadline=deadline, monotonic=self._monotonic)

        try:
            req_line_bytes = reader.read_crlf_line(MAX_REQUEST_LINE_BYTES)
            if req_line_bytes is None:
                return _problem_http_response(400, "empty_request", "Empty HTTP request.")
            try:
                req_line = req_line_bytes.decode("iso-8859-1")
            except UnicodeDecodeError:
                return _problem_http_response(400, "invalid_request_line", "Malformed HTTP request line.")

            parts = req_line.split(" ")
            if len(parts) != 3:
                return _problem_http_response(400, "invalid_request_line", "Malformed HTTP request line.")
            method, raw_target, version = parts
            if not method or not raw_target or version not in ("HTTP/1.0", "HTTP/1.1"):
                return _problem_http_response(400, "invalid_request_line", "Unsupported HTTP request syntax.")

            raw_headers: list[tuple[str, str]] = []
            header_bytes_total = 0
            while True:
                line_bytes = reader.read_crlf_line(MAX_HEADER_SECTION_BYTES)
                if line_bytes is None:
                    return _problem_http_response(400, "incomplete_headers", "Truncated HTTP headers.")
                if line_bytes == b"":
                    break
                header_bytes_total += len(line_bytes) + 2
                if header_bytes_total > MAX_HEADER_SECTION_BYTES or len(raw_headers) >= MAX_HEADER_COUNT:
                    return _problem_http_response(400, "headers_too_large", "HTTP headers exceed maximum size.")
                if line_bytes[0] in (32, 9):  # Reject obs-fold continuations
                    return _problem_http_response(400, "invalid_header", "Obsolete header line folding is forbidden.")
                colon = line_bytes.find(b":")
                if colon <= 0:
                    return _problem_http_response(400, "invalid_header", "Malformed HTTP header line.")
                h_name = line_bytes[:colon].decode("iso-8859-1")
                h_val = line_bytes[colon + 1 :].decode("iso-8859-1").strip(" \t")
                raw_headers.append((h_name, h_val))

            raw_path = raw_target.split("?", 1)[0]
            if raw_path == "/healthz" and method == "GET" and "?" not in raw_target and "#" not in raw_target:
                return _health_ok_response()

            is_exact_webhook_path = raw_path == self._webhook_path
            is_malformed_webhook_prefix = raw_path.startswith(self._webhook_path + "%") or (
                raw_path.startswith(self._webhook_path + "/")
                and not is_valid_webhook_url_syntax(raw_target)
            )
            if not (is_exact_webhook_path or is_malformed_webhook_prefix):
                return _problem_http_response(
                    404,
                    "not_found",
                    "Requested endpoint does not exist.",
                    instance=self._webhook_path,
                )

            # Exact pre-body preflight (405 -> 413 -> 415 -> 400 + Connection: close) BEFORE reading any body!
            preflight_err = self._dispatcher.preflight(
                method=method,
                url=raw_target,
                headers=raw_headers,
                instance=self._webhook_path,
            )
            if preflight_err is not None:
                return preflight_err

            if not is_exact_webhook_path:
                return _problem_http_response(
                    400,
                    "invalid_url",
                    "Webhook request path contains disallowed percent-encoded suffix.",
                    instance=self._webhook_path,
                )

            # Stream bounded body under the same monotonic Slowloris deadline
            te_vals = [v for k, v in raw_headers if k.lower() == "transfer-encoding"]
            cl_vals = [v for k, v in raw_headers if k.lower() == "content-length"]

            if te_vals:
                raw_body = reader.read_chunked_body(self._max_body_bytes)
            elif cl_vals:
                declared = int(cl_vals[0].strip(" \t"))
                if declared > self._max_body_bytes:
                    return _problem_http_response(
                        413,
                        "payload_too_large",
                        f"Webhook payload exceeds maximum allowed size ({self._max_body_bytes} bytes).",
                        instance=self._webhook_path,
                    )
                raw_body = reader.read_exact(declared)
            else:
                raw_body = b""

            return self._dispatcher.handle_request(
                method=method,
                url=raw_target,
                headers=raw_headers,
                raw_body=raw_body,
                instance=self._webhook_path,
                skip_preflight=True,
            )
        except _RequestTimeoutError:
            return _problem_http_response(
                408,
                "request_timeout",
                "Webhook HTTP request exceeded read timeout.",
                instance=self._webhook_path,
            )
        except _BadFramingError as exc:
            return _problem_http_response(
                exc.status,
                exc.code,
                exc.detail,
                instance=self._webhook_path,
            )

    @staticmethod
    def _write_response_safe(conn: socket.socket, resp: WebhookHttpResponse) -> None:
        try:
            conn.settimeout(2.0)
            conn.sendall(_format_http_response(resp))
        except OSError:
            pass

    def start(self) -> PaymosIoTDBWebhookServer:
        """Start serving in a background daemon thread."""
        if self._thread is not None and self._thread.is_alive():
            return self
        self._thread = threading.Thread(
            target=self._tcp_server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
            name="iotdb-paymos-webhook-server",
        )
        self._thread.start()
        return self

    def serve_forever(self) -> None:
        """Block and serve requests until interrupted or ``stop()`` is called.

        If the server was already started via ``start()`` or ``with server:``, waits on the
        existing background thread instead of starting a second concurrent selector loop.
        """
        if self._thread is not None and self._thread.is_alive():
            while self._thread is not None and self._thread.is_alive():
                self._thread.join(timeout=0.2)
            return
        self._tcp_server.serve_forever(poll_interval=0.1)

    def stop(self) -> None:
        """Shut down the server cleanly and release its socket."""
        try:
            self._tcp_server.shutdown()
        except Exception:
            pass
        try:
            self._tcp_server.server_close()
        except Exception:
            pass
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> PaymosIoTDBWebhookServer:
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()
