"""Apache IoTDB 1.3+ / 2.0+ time-series schema, strict path sanitizer, and bounded tablet builder.

Security and precision invariants:
- Deterministic environment-partitioned IoTDB Tree-model device paths:
  - ``root.{database}.{env}.{project_id}.invoices``
  - ``root.{database}.{env}.{project_id}.channel_deposits``
  - ``root.{database}.{env}.pos_events``
  where ``{env}`` is strictly ``"live"`` or ``"sandbox"`` (NEVER mixed).
- Strict IoTDB path/identifier injection defense rejects path traversal (``.``, ``..``,
  ``/``, ``\\``), backticks (`` ` ``), SQL injection syntax (``;``, ``--``, ``/*``,
  quotes, wildcards, whitespace), control characters, Unicode Bidi/LS/PS controls,
  lone UTF-16 surrogates, reserved SQL keywords, and credential/secret material.
- ZERO ``FLOAT`` or ``DOUBLE`` financial columns: every monetary measurement
  (``order_amount``, ``payment_expected``, ``payment_received``, ``payment_fee``,
  ``payment_net``, deposit ``amount``) is stored strictly as an exact canonical
  decimal ``TEXT`` string.
- ``asset_kind`` strictly classifies the 4 stablecoins (``USDT``, ``USDC``, ``USD1``,
  ``DAI``) as ``"stablecoin"`` and gold-backed ``XAUT`` (``ERC20``-only) as
  ``"gold_backed"`` — NEVER ``"stablecoin"``.
- Channel deposits enforce the 11 Payment Channel networks (rejecting deposit-only
  ``NEAR`` and ``SUI``), signed ``INT64`` ``chain_id`` coupling, and strict
  ``is_final == (status == "confirmed")``.
- Monotonic 9-state ``PaymosInvoiceReconciler`` integration suppresses stale or
  out-of-order invoice events so finalized states are never overwritten.
- Automatic ``PaymosRedactor`` scrubbing on every ``TEXT`` field and strict
  ``max_batch_rows`` / ``max_payload_bytes`` tablet chunking.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .catalog import (
    MAX_UNIX_TIMESTAMP,
    PAYMENT_CHANNEL_DEPOSIT_STATUSES,
    WEBHOOK_EVENTS,
    asset_kind,
    is_asset_compatible_with_network,
    is_crypto_currency,
    is_network_chain_id_compatible,
    is_payment_channel_network,
    is_valid_chain_id,
    is_valid_non_negative_decimal_amount,
    validate_payment_channel_deposit_id,
    validate_payment_channel_id,
    validate_resource_id,
)
from .problem import PaymosValidationError, build_problem_details
from .reconciler import (
    PaymosInvoiceReconciler,
    PaymosInvoiceState,
    ReconcileResult,
    sanitize_invoice_state,
)
from .redactor import (
    PaymosRedactor,
    contains_anchored_secret_prefix,
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
)

__all__ = (
    "ALLOWED_IOTDB_DATA_TYPES",
    "CHANNEL_DEPOSIT_MEASUREMENTS",
    "CHANNEL_DEPOSIT_SCHEMA",
    "DEFAULT_IOTDB_DATABASE",
    "DEFAULT_MAX_BATCH_ROWS",
    "DEFAULT_MAX_PAYLOAD_BYTES",
    "FORBIDDEN_FINANCIAL_IOTDB_TYPES",
    "INVOICE_MEASUREMENTS",
    "INVOICE_SCHEMA",
    "MAX_ALLOWED_BATCH_ROWS",
    "MAX_ALLOWED_PAYLOAD_BYTES",
    "MIN_ALLOWED_PAYLOAD_BYTES",
    "POS_EVENT_MEASUREMENTS",
    "POS_EVENT_SCHEMA",
    "IoTDBTablet",
    "PaymosDepositFinalityTracker",
    "PaymosIoTDBTabletBuilder",
    "TabletAppendResult",
    "build_channel_deposits_device_path",
    "build_invoices_device_path",
    "build_iotdb_device_path",
    "build_pos_events_device_path",
    "describe_iotdb_schemas",
    "normalize_environment",
    "validate_iotdb_database",
    "validate_iotdb_device_path",
    "validate_iotdb_segment",
)

DEFAULT_IOTDB_DATABASE = "paymos"
DEFAULT_MAX_BATCH_ROWS = 500
MAX_ALLOWED_BATCH_ROWS = 10_000
DEFAULT_MAX_PAYLOAD_BYTES = 524_288  # 512 KiB
MIN_ALLOWED_PAYLOAD_BYTES = 1024
MAX_ALLOWED_PAYLOAD_BYTES = 1_048_576  # 1 MiB

ALLOWED_IOTDB_DATA_TYPES: frozenset[str] = frozenset(
    {"BOOLEAN", "INT32", "INT64", "TEXT", "STRING"}
)
FORBIDDEN_FINANCIAL_IOTDB_TYPES: frozenset[str] = frozenset({"FLOAT", "DOUBLE"})

_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1
_INT32_MIN = -(1 << 31)
_INT32_MAX = (1 << 31) - 1
_MAX_EPOCH_MS = MAX_UNIX_TIMESTAMP * 1000 + 999

_DATABASE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}\Z", re.ASCII)
_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_]{0,63}\Z", re.ASCII)
_HAS_ALPHA_OR_UNDERSCORE_RE = re.compile(r"[A-Za-z_]", re.ASCII)
_MEASUREMENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}\Z", re.ASCII)

_RESERVED_IOTDB_SEGMENTS: frozenset[str] = frozenset(
    {
        "root",
        "select",
        "drop",
        "delete",
        "insert",
        "from",
        "where",
        "into",
        "set",
        "create",
        "alter",
        "union",
        "grant",
        "revoke",
        "show",
        "null",
        "true",
        "false",
    }
)
_BIDI_CONTROL_CODES: frozenset[int] = frozenset(
    {
        0x061C,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    }
)
_DEPOSIT_STATUS_SET = frozenset(PAYMENT_CHANNEL_DEPOSIT_STATUSES)
_WEBHOOK_EVENT_SET = frozenset(WEBHOOK_EVENTS)

# Exact Apache IoTDB Tree-model measurement schemas (ZERO FLOAT/DOUBLE columns!).
INVOICE_SCHEMA: tuple[tuple[str, str], ...] = (
    ("invoice_id", "TEXT"),
    ("status", "TEXT"),
    ("is_final", "BOOLEAN"),
    ("order_amount", "TEXT"),
    ("order_currency", "TEXT"),
    ("payment_currency", "TEXT"),
    ("payment_network", "TEXT"),
    ("chain_id", "INT64"),
    ("payment_expected", "TEXT"),
    ("payment_received", "TEXT"),
    ("payment_fee", "TEXT"),
    ("payment_net", "TEXT"),
    ("asset_kind", "TEXT"),
    ("paid_late", "BOOLEAN"),
    ("paid_late_at", "INT64"),
    ("expires_at", "INT64"),
)
INVOICE_MEASUREMENTS: tuple[str, ...] = tuple(name for name, _ in INVOICE_SCHEMA)

CHANNEL_DEPOSIT_SCHEMA: tuple[tuple[str, str], ...] = (
    ("deposit_id", "TEXT"),
    ("payment_channel_id", "TEXT"),
    ("currency", "TEXT"),
    ("asset_kind", "TEXT"),
    ("network", "TEXT"),
    ("chain_id", "INT64"),
    ("amount", "TEXT"),
    ("status", "TEXT"),
    ("is_final", "BOOLEAN"),
    ("tx_hash", "TEXT"),
    ("blocked_reason", "TEXT"),
)
CHANNEL_DEPOSIT_MEASUREMENTS: tuple[str, ...] = tuple(name for name, _ in CHANNEL_DEPOSIT_SCHEMA)

POS_EVENT_SCHEMA: tuple[tuple[str, str], ...] = (
    ("event_id", "TEXT"),
    ("event_type", "TEXT"),
    ("occurred_at_ms", "INT64"),
    ("is_test", "BOOLEAN"),
    ("applied", "BOOLEAN"),
    ("reconcile_reason", "TEXT"),
)
POS_EVENT_MEASUREMENTS: tuple[str, ...] = tuple(name for name, _ in POS_EVENT_SCHEMA)


def _validation_error(code: str, detail: str) -> PaymosValidationError:
    return PaymosValidationError(build_problem_details(400, code=code, detail=detail))


def _contains_bidi_or_unsafe_unicode(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code in _BIDI_CONTROL_CODES or code == 0x2028 or code == 0x2029:
            return True
    return False


def _contains_sql_or_path_injection(value: str) -> bool:
    for token in (".", "..", "`", ";", "--", "/*", "*/", "'", '"', "/", "\\", "*", "?", "%"):
        if token in value:
            return True
    return False


def normalize_environment(is_test: object = None, *, environment: str | None = None) -> str:
    """Resolve canonical IoTDB environment partition (``"live"`` or ``"sandbox"``)."""
    if environment is not None:
        if not isinstance(environment, str) or environment not in ("live", "sandbox"):
            raise _validation_error("invalid_environment", "environment must be 'live' or 'sandbox'.")
        if is_test is not None:
            if not isinstance(is_test, bool):
                raise _validation_error("invalid_environment", "is_test must be a strict bool.")
            expected = "sandbox" if is_test else "live"
            if expected != environment:
                raise _validation_error(
                    "environment_mismatch",
                    "Record is_test flag contradicts configured IoTDB environment.",
                )
        return environment
    if not isinstance(is_test, bool):
        raise _validation_error(
            "invalid_environment",
            "Explicit boolean is_test or environment ('live'|'sandbox') is required for IoTDB partitioning.",
        )
    return "sandbox" if is_test else "live"


def validate_iotdb_database(database: object) -> str:
    """Validate an Apache IoTDB database node name fail-closed against path/SQL injection."""
    if not isinstance(database, str) or not database:
        raise _validation_error("invalid_iotdb_database", "IoTDB database name is required.")
    if (
        contains_control_char(database)
        or contains_lone_surrogate(database)
        or _contains_bidi_or_unsafe_unicode(database)
        or any(ch.isspace() for ch in database)
        or _contains_sql_or_path_injection(database)
    ):
        raise _validation_error(
            "invalid_iotdb_database",
            "IoTDB database name contains disallowed path, SQL, or control characters.",
        )
    if _DATABASE_RE.fullmatch(database) is None:
        raise _validation_error(
            "invalid_iotdb_database",
            "IoTDB database name must match ^[A-Za-z][A-Za-z0-9_]{0,63}$.",
        )
    if database.lower() in _RESERVED_IOTDB_SEGMENTS:
        raise _validation_error(
            "invalid_iotdb_database",
            "IoTDB database name must not be a reserved IoTDB/SQL keyword.",
        )
    if contains_anchored_secret_prefix(database) or redact_secrets(database) != database:
        raise _validation_error(
            "invalid_iotdb_database",
            "IoTDB database name must not contain credential or secret material.",
        )
    return database


def validate_iotdb_segment(value: object, *, field_name: str = "segment") -> str:
    """Strictly validate a single IoTDB tree path segment (e.g. ``project_id`` or ``device_id``).

    Rejects path traversal (``.``, ``..``, ``/``, ``\\``), backticks, SQL injection tokens
    (``;``, ``--``, ``/*``, quotes), control chars, Unicode controls, lone surrogates,
    pure-integer segments, reserved keywords, and secret prefixes.
    """
    if not isinstance(value, str) or not value:
        raise _validation_error("invalid_iotdb_segment", f"IoTDB {field_name} is required.")
    if (
        contains_control_char(value)
        or contains_lone_surrogate(value)
        or _contains_bidi_or_unsafe_unicode(value)
        or any(ch.isspace() for ch in value)
        or _contains_sql_or_path_injection(value)
    ):
        raise _validation_error(
            "invalid_iotdb_segment",
            f"IoTDB {field_name} contains disallowed path, backtick, SQL, or control characters.",
        )
    if _SEGMENT_RE.fullmatch(value) is None or _HAS_ALPHA_OR_UNDERSCORE_RE.search(value) is None:
        raise _validation_error(
            "invalid_iotdb_segment",
            f"IoTDB {field_name} must be a safe unquoted ASCII identifier (1..64 chars, not pure digits).",
        )
    if value.lower() in _RESERVED_IOTDB_SEGMENTS:
        raise _validation_error(
            "invalid_iotdb_segment",
            f"IoTDB {field_name} must not be a reserved IoTDB/SQL keyword.",
        )
    if contains_anchored_secret_prefix(value) or redact_secrets(value) != value:
        raise _validation_error(
            "invalid_iotdb_segment",
            f"IoTDB {field_name} must not contain credential or secret material.",
        )
    return value


def build_iotdb_device_path(
    *segments: str,
    database: str = DEFAULT_IOTDB_DATABASE,
    environment: str,
) -> str:
    """Build a canonical validated IoTDB Tree-model device path ``root.{database}.{env}.{seg...}``."""
    valid_db = validate_iotdb_database(database)
    valid_env = normalize_environment(environment=environment)
    if not segments:
        raise _validation_error("invalid_iotdb_device", "At least one device segment is required.")
    validated = [validate_iotdb_segment(seg, field_name="device_segment") for seg in segments]
    return ".".join(["root", valid_db, valid_env, *validated])


def build_invoices_device_path(
    project_id: str,
    *,
    environment: str,
    database: str = DEFAULT_IOTDB_DATABASE,
) -> str:
    """Build ``root.{database}.{env}.{project_id}.invoices``."""
    valid_project = validate_iotdb_segment(project_id, field_name="project_id")
    return build_iotdb_device_path(valid_project, "invoices", database=database, environment=environment)


def build_channel_deposits_device_path(
    project_id: str,
    *,
    environment: str,
    database: str = DEFAULT_IOTDB_DATABASE,
) -> str:
    """Build ``root.{database}.{env}.{project_id}.channel_deposits``."""
    valid_project = validate_iotdb_segment(project_id, field_name="project_id")
    return build_iotdb_device_path(
        valid_project, "channel_deposits", database=database, environment=environment
    )


def build_pos_events_device_path(
    *,
    environment: str,
    database: str = DEFAULT_IOTDB_DATABASE,
) -> str:
    """Build ``root.{database}.{env}.pos_events``."""
    return build_iotdb_device_path("pos_events", database=database, environment=environment)


def validate_iotdb_device_path(device_path: object) -> str:
    """Strictly validate a full IoTDB Tree-model device path ``root.<db>.<env>.<seg...>``."""
    if not isinstance(device_path, str) or not device_path or len(device_path) > 512:
        raise _validation_error("invalid_iotdb_device", "IoTDB device path is invalid.")
    if (
        contains_control_char(device_path)
        or contains_lone_surrogate(device_path)
        or _contains_bidi_or_unsafe_unicode(device_path)
        or any(ch.isspace() for ch in device_path)
    ):
        raise _validation_error("invalid_iotdb_device", "IoTDB device path contains disallowed characters.")
    parts = device_path.split(".")
    if len(parts) < 4 or parts[0] != "root":
        raise _validation_error(
            "invalid_iotdb_device",
            "IoTDB device path must follow root.<database>.<live|sandbox>.<segment...>.",
        )
    validate_iotdb_database(parts[1])
    normalize_environment(environment=parts[2])
    for seg in parts[3:]:
        validate_iotdb_segment(seg, field_name="device_segment")
    return device_path


def describe_iotdb_schemas(
    *,
    database: str = DEFAULT_IOTDB_DATABASE,
    environment: str = "live",
    project_id: str = "prj_example",
) -> dict[str, Any]:
    """Return a machine-readable description of all 3 Paymos IoTDB telemetry device schemas."""
    return {
        "database": validate_iotdb_database(database),
        "environment": normalize_environment(environment=environment),
        "devices": {
            "invoices": {
                "device_path": build_invoices_device_path(
                    project_id, environment=environment, database=database
                ),
                "schema": [{"measurement": m, "data_type": dt} for m, dt in INVOICE_SCHEMA],
            },
            "channel_deposits": {
                "device_path": build_channel_deposits_device_path(
                    project_id, environment=environment, database=database
                ),
                "schema": [{"measurement": m, "data_type": dt} for m, dt in CHANNEL_DEPOSIT_SCHEMA],
            },
            "pos_events": {
                "device_path": build_pos_events_device_path(
                    environment=environment, database=database
                ),
                "schema": [{"measurement": m, "data_type": dt} for m, dt in POS_EVENT_SCHEMA],
            },
        },
    }


def _validate_cell_value(value: Any, data_type: str, measurement: str) -> None:
    if value is None:
        return
    if data_type == "BOOLEAN":
        if not isinstance(value, bool):
            raise _validation_error(
                "invalid_tablet_value",
                f"Measurement '{measurement}' expects BOOLEAN (strict bool or None).",
            )
    elif data_type == "INT32":
        if isinstance(value, bool) or not isinstance(value, int) or not (_INT32_MIN <= value <= _INT32_MAX):
            raise _validation_error(
                "invalid_tablet_value",
                f"Measurement '{measurement}' expects INT32.",
            )
    elif data_type == "INT64":
        if isinstance(value, bool) or not isinstance(value, int) or not (_INT64_MIN <= value <= _INT64_MAX):
            raise _validation_error(
                "invalid_tablet_value",
                f"Measurement '{measurement}' expects INT64.",
            )
    elif data_type in ("TEXT", "STRING"):
        if (
            not isinstance(value, str)
            or contains_lone_surrogate(value)
            or contains_control_char(value)
            or _contains_bidi_or_unsafe_unicode(value)
        ):
            raise _validation_error(
                "invalid_tablet_value",
                f"Measurement '{measurement}' expects clean TEXT string (no floats, controls, Bidi, or ANSI).",
            )
        if contains_anchored_secret_prefix(value) or redact_secrets(value) != value:
            raise _validation_error(
                "secret_in_tablet",
                f"Measurement '{measurement}' must not contain unredacted credentials or secrets.",
            )
    else:
        raise _validation_error(
            "forbidden_iotdb_type",
            f"Unsupported or forbidden IoTDB data type '{data_type}' for '{measurement}'.",
        )


@dataclass(frozen=True)
class IoTDBTablet:
    """Immutable column-major Apache IoTDB tablet batch ready for REST v2 or native Session writes.

    ``values`` is stored strictly column-major (``values[col_idx][row_idx]``) to match
    Apache IoTDB REST API v2 ``POST /rest/v2/insertTablet``. Call ``to_session_rows()``
    to obtain transposed row-major values for the native ``apache-iotdb`` Python SDK
    ``iotdb.utils.Tablet.Tablet``.
    """

    device: str
    timestamps: tuple[int, ...]
    measurements: tuple[str, ...]
    data_types: tuple[str, ...]
    values: tuple[tuple[Any, ...], ...]
    is_aligned: bool = False

    def __post_init__(self) -> None:
        validate_iotdb_device_path(self.device)
        if not isinstance(self.is_aligned, bool):
            raise _validation_error("invalid_tablet", "is_aligned must be a strict bool.")
        if not self.timestamps:
            raise _validation_error("invalid_tablet", "IoTDBTablet must contain at least one timestamp.")
        if not self.measurements or len(self.measurements) != len(self.data_types):
            raise _validation_error(
                "invalid_tablet",
                "measurements and data_types must be non-empty and equal length.",
            )
        if len(self.values) != len(self.measurements):
            raise _validation_error(
                "invalid_tablet",
                "values must be column-major with one column per measurement.",
            )
        seen_m: set[str] = set()
        for m, dt in zip(self.measurements, self.data_types):
            if not isinstance(m, str) or _MEASUREMENT_RE.fullmatch(m) is None:
                raise _validation_error("invalid_tablet", "Invalid IoTDB measurement identifier.")
            if m.lower() in _RESERVED_IOTDB_SEGMENTS:
                raise _validation_error(
                    "invalid_tablet",
                    "IoTDB measurement name must not be a reserved SQL/IoTDB keyword.",
                )
            if contains_anchored_secret_prefix(m) or redact_secrets(m) != m:
                raise _validation_error(
                    "invalid_tablet",
                    "IoTDB measurement name must not contain credential or secret material.",
                )
            if m in seen_m:
                raise _validation_error("invalid_tablet", "Duplicate IoTDB measurement name in tablet.")
            seen_m.add(m)
            if not isinstance(dt, str) or dt not in ALLOWED_IOTDB_DATA_TYPES:
                raise _validation_error(
                    "forbidden_iotdb_type",
                    "IoTDB data_type must be BOOLEAN, INT32, INT64, TEXT, or STRING (ZERO FLOAT/DOUBLE).",
                )

        row_count = len(self.timestamps)
        for ts in self.timestamps:
            if isinstance(ts, bool) or not isinstance(ts, int) or not (0 <= ts <= _MAX_EPOCH_MS):
                raise _validation_error(
                    "invalid_timestamp",
                    "IoTDB tablet timestamps must be non-negative INT64 epoch milliseconds.",
                )

        for col_idx, col in enumerate(self.values):
            if len(col) != row_count:
                raise _validation_error(
                    "invalid_tablet",
                    "Every measurement column in IoTDBTablet must match len(timestamps).",
                )
            m = self.measurements[col_idx]
            dt = self.data_types[col_idx]
            for cell in col:
                _validate_cell_value(cell, dt, m)

    @property
    def row_count(self) -> int:
        return len(self.timestamps)

    def to_rest_v2_payload(self) -> dict[str, Any]:
        """Serialize to canonical Apache IoTDB REST API v2 ``POST /rest/v2/insertTablet`` dict."""
        return {
            "device": self.device,
            "is_aligned": self.is_aligned,
            "timestamps": list(self.timestamps),
            "measurements": list(self.measurements),
            "data_types": list(self.data_types),
            "values": [list(col) for col in self.values],
        }

    def to_rest_v2_json(self) -> str:
        """Serialize to compact UTF-8 JSON for ``POST /rest/v2/insertTablet``."""
        return json.dumps(self.to_rest_v2_payload(), ensure_ascii=False, separators=(",", ":"))

    def to_session_rows(self) -> list[list[Any]]:
        """Transpose column-major ``values`` to row-major lists for native ``iotdb.utils.Tablet``."""
        rows: list[list[Any]] = []
        col_count = len(self.measurements)
        for r_idx in range(len(self.timestamps)):
            rows.append([self.values[c_idx][r_idx] for c_idx in range(col_count)])
        return rows


@dataclass(frozen=True)
class TabletAppendResult:
    """Outcome of appending a Paymos record into ``PaymosIoTDBTabletBuilder``."""

    enqueued: bool
    device: str | None
    reason: str
    reconcile_result: ReconcileResult | None = None


def _normalize_timestamp_ms(
    timestamp_ms: object,
    *,
    fallback_seconds: int | None = None,
    clock: Callable[[], float] | None = None,
) -> int:
    if timestamp_ms is not None:
        if isinstance(timestamp_ms, bool) or not isinstance(timestamp_ms, int):
            raise _validation_error("invalid_timestamp", "timestamp_ms must be a strict integer.")
        if not (0 <= timestamp_ms <= _MAX_EPOCH_MS):
            raise _validation_error("invalid_timestamp", "timestamp_ms is out of valid millisecond bounds.")
        return timestamp_ms
    if fallback_seconds is not None:
        if isinstance(fallback_seconds, bool) or not isinstance(fallback_seconds, int):
            raise _validation_error("invalid_timestamp", "Fallback timestamp must be a strict integer.")
        if not (0 <= fallback_seconds <= MAX_UNIX_TIMESTAMP):
            raise _validation_error("invalid_timestamp", "Fallback timestamp is out of valid Unix seconds bounds.")
        return fallback_seconds * 1000
    now_fn = clock or time.time
    return int(now_fn() * 1000)


class PaymosDepositFinalityTracker:
    """Thread-safe, environment-partitioned finality tracker for Payment Channel deposits.

    Partitions state strictly by ``(live|sandbox, deposit_id)``. Permits open-lifecycle
    transitions (``confirming <-> reorged -> confirmed``) while suppressing any post-``confirmed``
    ``reorged``, ``confirming``, or duplicate ``confirmed`` transitions.
    """

    def __init__(self, *, max_entries: int = 50_000) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise _validation_error("invalid_config", "max_entries must be a positive integer.")
        self._max_entries = max_entries
        self._lock = threading.RLock()
        self._statuses: dict[str, str] = {}

    @staticmethod
    def _key(environment: str, deposit_id: str) -> str:
        env = normalize_environment(environment=environment)
        try:
            dep_id = validate_payment_channel_deposit_id(deposit_id)
        except ValueError as exc:
            raise _validation_error("invalid_deposit_id", "Invalid payment channel deposit_id.") from exc
        return f"{env}:{dep_id}"

    def status_for(self, environment: str, deposit_id: str) -> str | None:
        key = self._key(environment, deposit_id)
        with self._lock:
            return self._statuses.get(key)

    def is_confirmed(self, environment: str, deposit_id: str) -> bool:
        return self.status_for(environment, deposit_id) == "confirmed"

    def can_apply(self, environment: str, deposit_id: str, incoming_status: str) -> tuple[bool, str]:
        if not isinstance(incoming_status, str) or incoming_status not in _DEPOSIT_STATUS_SET:
            raise _validation_error(
                "invalid_deposit_status",
                "Channel deposit status must be 'confirming', 'reorged', or 'confirmed'.",
            )
        key = self._key(environment, deposit_id)
        with self._lock:
            cur = self._statuses.get(key)
            if cur == "confirmed":
                return False, "deposit_already_confirmed"
            prev = cur if cur is not None else "new"
            return True, f"deposit:{prev}->{incoming_status}"

    def record(self, environment: str, deposit_id: str, status: str) -> None:
        if not isinstance(status, str) or status not in _DEPOSIT_STATUS_SET:
            raise _validation_error(
                "invalid_deposit_status",
                "Channel deposit status must be 'confirming', 'reorged', or 'confirmed'.",
            )
        key = self._key(environment, deposit_id)
        with self._lock:
            if self._statuses.get(key) == "confirmed":
                return
            if key not in self._statuses and len(self._statuses) >= self._max_entries:
                oldest = next(iter(self._statuses))
                self._statuses.pop(oldest, None)
            self._statuses[key] = status

    def clear(self) -> None:
        with self._lock:
            self._statuses.clear()

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._statuses)


def _scrub_opt_text(
    value: object,
    *,
    redactor: PaymosRedactor,
    max_len: int = 256,
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise _validation_error("invalid_text_field", "Expected a string telemetry field.")
    if contains_lone_surrogate(value):
        raise _validation_error("invalid_text_field", "Telemetry text field contains lone UTF-16 surrogates.")
    no_bidi = "".join(ch for ch in value if ord(ch) not in _BIDI_CONTROL_CODES and ch not in ("\u2028", "\u2029"))
    cleaned = redactor.redact_and_truncate(no_bidi, max_len)
    return cleaned


def _resolve_invoice_asset_kind(state: PaymosInvoiceState) -> str | None:
    if state.payment_expected is not None:
        return asset_kind(state.payment_expected.currency)
    if state.payment_received is not None:
        return asset_kind(state.payment_received.currency)
    if state.payment_fee is not None:
        return asset_kind(state.payment_fee.currency)
    if state.payment_net is not None:
        return asset_kind(state.payment_net.currency)
    if state.order_money is not None:
        return asset_kind(state.order_money.currency)
    return None


def _build_chunk_tablet(
    *,
    device: str,
    schema: tuple[tuple[str, str], ...],
    rows: list[tuple[int, int, tuple[Any, ...]]],
    is_aligned: bool,
) -> IoTDBTablet:
    timestamps = tuple(r[0] for r in rows)
    measurements = tuple(m for m, _ in schema)
    data_types = tuple(dt for _, dt in schema)
    col_count = len(schema)
    columns = tuple(tuple(r[2][c] for r in rows) for c in range(col_count))
    return IoTDBTablet(
        device=device,
        timestamps=timestamps,
        measurements=measurements,
        data_types=data_types,
        values=columns,
        is_aligned=is_aligned,
    )


class PaymosIoTDBTabletBuilder:
    """Bounded, reconciled, secret-scrubbed batch builder for Apache IoTDB telemetry tablets.

    Accumulates normalized Paymos ``invoices``, ``channel_deposits``, and ``pos_events`` rows
    into per-device buffers, then emits column-major ``IoTDBTablet`` batches bounded by both
    ``max_batch_rows`` and ``max_payload_bytes``.
    """

    def __init__(
        self,
        *,
        database: str = DEFAULT_IOTDB_DATABASE,
        default_environment: str | None = None,
        default_project_id: str | None = None,
        max_batch_rows: int = DEFAULT_MAX_BATCH_ROWS,
        max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
        is_aligned: bool = False,
        redactor: PaymosRedactor | None = None,
        reconciler: PaymosInvoiceReconciler | None = None,
        deposit_tracker: PaymosDepositFinalityTracker | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._database = validate_iotdb_database(database)
        self._default_environment = (
            normalize_environment(environment=default_environment)
            if default_environment is not None
            else None
        )
        self._default_project_id = (
            validate_iotdb_segment(default_project_id, field_name="project_id")
            if default_project_id is not None
            else None
        )
        if (
            isinstance(max_batch_rows, bool)
            or not isinstance(max_batch_rows, int)
            or not (1 <= max_batch_rows <= MAX_ALLOWED_BATCH_ROWS)
        ):
            raise _validation_error(
                "invalid_config",
                f"max_batch_rows must be an integer between 1 and {MAX_ALLOWED_BATCH_ROWS}.",
            )
        if (
            isinstance(max_payload_bytes, bool)
            or not isinstance(max_payload_bytes, int)
            or not (MIN_ALLOWED_PAYLOAD_BYTES <= max_payload_bytes <= MAX_ALLOWED_PAYLOAD_BYTES)
        ):
            raise _validation_error(
                "invalid_config",
                f"max_payload_bytes must be between {MIN_ALLOWED_PAYLOAD_BYTES} and {MAX_ALLOWED_PAYLOAD_BYTES}.",
            )
        if not isinstance(is_aligned, bool):
            raise _validation_error("invalid_config", "is_aligned must be a strict bool.")

        self._max_batch_rows = max_batch_rows
        self._max_payload_bytes = max_payload_bytes
        self._is_aligned = is_aligned
        self._redactor = redactor if redactor is not None else PaymosRedactor()
        self._reconciler = reconciler if reconciler is not None else PaymosInvoiceReconciler()
        self._deposit_tracker = (
            deposit_tracker if deposit_tracker is not None else PaymosDepositFinalityTracker()
        )
        self._clock = clock or time.time
        self._seq = 0
        # device_path -> (schema, list[(ts_ms, seq, row_tuple)])
        self._buffers: dict[str, tuple[tuple[tuple[str, str], ...], list[tuple[int, int, tuple[Any, ...]]]]] = {}

    @property
    def database(self) -> str:
        return self._database

    @property
    def reconciler(self) -> PaymosInvoiceReconciler:
        return self._reconciler

    @property
    def deposit_tracker(self) -> PaymosDepositFinalityTracker:
        return self._deposit_tracker

    @property
    def pending_rows(self) -> int:
        return sum(len(rows) for _schema, rows in self._buffers.values())

    @property
    def max_batch_rows(self) -> int:
        return self._max_batch_rows

    @property
    def max_payload_bytes(self) -> int:
        return self._max_payload_bytes

    def _resolve_project_id(self, project_id: object) -> str:
        raw = project_id if project_id is not None else self._default_project_id
        return validate_iotdb_segment(raw, field_name="project_id")

    def _resolve_env(self, is_test: object) -> str:
        if is_test is not None:
            return normalize_environment(is_test=is_test, environment=self._default_environment)
        return normalize_environment(environment=self._default_environment)

    def _enqueue_row(
        self,
        device: str,
        schema: tuple[tuple[str, str], ...],
        ts_ms: int,
        row: tuple[Any, ...],
    ) -> None:
        # Validate single row fits within max_payload_bytes fail-closed at enqueue time.
        probe = _build_chunk_tablet(
            device=device,
            schema=schema,
            rows=[(ts_ms, 0, row)],
            is_aligned=self._is_aligned,
        )
        encoded_size = len(probe.to_rest_v2_json().encode("utf-8"))
        if encoded_size > self._max_payload_bytes:
            raise _validation_error(
                "row_exceeds_payload_limit",
                "Single IoTDB telemetry row exceeds max_payload_bytes.",
            )
        self._seq += 1
        entry = self._buffers.get(device)
        if entry is None:
            self._buffers[device] = (schema, [(ts_ms, self._seq, row)])
        else:
            entry[1].append((ts_ms, self._seq, row))

    def _invoice_state_to_row(self, state: PaymosInvoiceState) -> tuple[Any, ...]:
        pay_currency: str | None = None
        for m_amt in (
            state.payment_received,
            state.payment_expected,
            state.payment_fee,
            state.payment_net,
        ):
            if m_amt is not None:
                pay_currency = m_amt.currency
                break

        kind = _resolve_invoice_asset_kind(state)
        return (
            _scrub_opt_text(state.invoice_id, redactor=self._redactor, max_len=128),
            state.status,
            state.is_final,
            state.order_money.amount if state.order_money is not None else None,
            state.order_money.currency if state.order_money is not None else None,
            pay_currency,
            state.payment_network,
            state.chain_id,
            state.payment_expected.amount if state.payment_expected is not None else None,
            state.payment_received.amount if state.payment_received is not None else None,
            state.payment_fee.amount if state.payment_fee is not None else None,
            state.payment_net.amount if state.payment_net is not None else None,
            kind,
            state.paid_late,
            state.paid_late_at,
            state.expires_at,
        )

    def add_invoice(
        self,
        record: PaymosInvoiceState | Mapping[str, Any],
        *,
        timestamp_ms: int | None = None,
        is_test: bool | None = None,
        project_id: str | None = None,
        reconcile: bool = True,
        commit_reconciler: bool = True,
    ) -> TabletAppendResult:
        """Validate, monotonically reconcile, scrub, and buffer a Paymos invoice record."""
        try:
            clean_in = sanitize_invoice_state(record)
        except ValueError as exc:
            raise _validation_error("invalid_invoice", "Invalid Paymos invoice telemetry record.") from exc

        eff_is_test = is_test if is_test is not None else clean_in.is_test
        if is_test is not None and clean_in.is_test is not None and is_test != clean_in.is_test:
            raise _validation_error(
                "environment_mismatch",
                "Explicit is_test contradicts invoice record is_test.",
            )
        env = self._resolve_env(eff_is_test)
        raw_proj = project_id if project_id is not None else clean_in.project_id
        proj = self._resolve_project_id(raw_proj)
        device = build_invoices_device_path(proj, environment=env, database=self._database)

        # Ensure clean state carries resolved environment & project_id for consistent reconciliation.
        if clean_in.is_test is None or clean_in.project_id is None:
            clean_in = PaymosInvoiceState(
                invoice_id=clean_in.invoice_id,
                status=clean_in.status,
                is_final=clean_in.is_final,
                is_test=(env == "sandbox") if clean_in.is_test is None else clean_in.is_test,
                project_id=proj if clean_in.project_id is None else clean_in.project_id,
                external_order_id=clean_in.external_order_id,
                payment_url=clean_in.payment_url,
                order_money=clean_in.order_money,
                payment_expected=clean_in.payment_expected,
                payment_received=clean_in.payment_received,
                payment_fee=clean_in.payment_fee,
                payment_net=clean_in.payment_net,
                payment_network=clean_in.payment_network,
                chain_id=clean_in.chain_id,
                created_at=clean_in.created_at,
                updated_at=clean_in.updated_at,
                expires_at=clean_in.expires_at,
                paid_late=clean_in.paid_late,
                paid_late_at=clean_in.paid_late_at,
                last_event_id=clean_in.last_event_id,
                last_event_type=clean_in.last_event_type,
                last_occurred_at=clean_in.last_occurred_at,
            )

        rec_result: ReconcileResult | None = None
        state_to_emit = clean_in
        if reconcile:
            try:
                rec_result = self._reconciler.reconcile(clean_in, commit=commit_reconciler)
            except ValueError as exc:
                raise _validation_error("invalid_invoice_state", "Invoice reconciliation failed.") from exc
            if not rec_result.applied:
                return TabletAppendResult(
                    enqueued=False,
                    device=device,
                    reason=rec_result.reason,
                    reconcile_result=rec_result,
                )
            state_to_emit = rec_result.state

        fallback_sec = (
            state_to_emit.last_occurred_at
            or state_to_emit.updated_at
            or state_to_emit.paid_late_at
            or state_to_emit.created_at
        )
        ts_ms = _normalize_timestamp_ms(timestamp_ms, fallback_seconds=fallback_sec, clock=self._clock)
        row = self._invoice_state_to_row(state_to_emit)
        self._enqueue_row(device, INVOICE_SCHEMA, ts_ms, row)
        return TabletAppendResult(
            enqueued=True,
            device=device,
            reason=rec_result.reason if rec_result is not None else "enqueued",
            reconcile_result=rec_result,
        )

    def add_invoice_webhook(
        self,
        event: Any,
        *,
        project_id: str | None = None,
        emit_pos_event: bool = False,
        commit_reconciler: bool = True,
    ) -> TabletAppendResult:
        """Reconcile a verified ``invoice.*`` ``WebhookEvent`` and buffer its IoTDB invoice row."""
        event_type = getattr(event, "event_type", None)
        if not isinstance(event_type, str) or not event_type.startswith("invoice."):
            raise _validation_error("invalid_event", "Expected a verified invoice.* WebhookEvent.")
        data = getattr(event, "data", None)
        if not isinstance(data, Mapping):
            raise _validation_error("invalid_event", "WebhookEvent.data must be a mapping.")

        ev_is_test = getattr(event, "is_test", data.get("is_test"))
        env = self._resolve_env(ev_is_test)
        proj = self._resolve_project_id(project_id if project_id is not None else data.get("project_id"))
        device = build_invoices_device_path(proj, environment=env, database=self._database)

        try:
            rec_result = self._reconciler.reconcile_webhook(event, commit=commit_reconciler)
        except ValueError as exc:
            raise _validation_error("invalid_invoice_state", "Invoice webhook reconciliation failed.") from exc

        if not rec_result.applied:
            return TabletAppendResult(
                enqueued=False,
                device=device,
                reason=rec_result.reason,
                reconcile_result=rec_result,
            )

        occurred_at = getattr(event, "occurred_at", None)
        ts_ms = _normalize_timestamp_ms(None, fallback_seconds=occurred_at, clock=self._clock)
        row = self._invoice_state_to_row(rec_result.state)
        self._enqueue_row(device, INVOICE_SCHEMA, ts_ms, row)

        if emit_pos_event:
            self.add_pos_event(
                event,
                applied=True,
                reconcile_reason=rec_result.reason,
                is_test=(env == "sandbox"),
            )

        return TabletAppendResult(
            enqueued=True,
            device=device,
            reason=rec_result.reason,
            reconcile_result=rec_result,
        )

    def add_channel_deposit(
        self,
        record: Mapping[str, Any],
        *,
        timestamp_ms: int | None = None,
        is_test: bool | None = None,
        project_id: str | None = None,
        blocked_reason: str | None = None,
        track_finality: bool = True,
        commit_finality: bool = True,
    ) -> TabletAppendResult:
        """Validate, scrub, and buffer a Payment Channel deposit telemetry row.

        Strictly enforces the 11 Payment Channel networks (rejecting deposit-only ``NEAR``/``SUI``),
        coupled signed ``INT64`` ``chain_id``, exact ``TEXT`` decimal ``amount``, and strict
        ``is_final == (status == "confirmed")``.
        """
        if not isinstance(record, Mapping):
            raise _validation_error("invalid_deposit", "Channel deposit record must be a mapping.")

        raw_is_test = record.get("is_test")
        if raw_is_test is not None and not isinstance(raw_is_test, bool):
            raise _validation_error("invalid_deposit", "Deposit is_test must be a strict boolean.")
        if is_test is not None and raw_is_test is not None and is_test != raw_is_test:
            raise _validation_error("environment_mismatch", "Deposit is_test contradicts explicit is_test.")
        eff_is_test = raw_is_test if raw_is_test is not None else is_test
        env = self._resolve_env(eff_is_test)
        env_bool = env == "sandbox"

        proj = self._resolve_project_id(project_id if project_id is not None else record.get("project_id"))
        device = build_channel_deposits_device_path(proj, environment=env, database=self._database)

        raw_dep_id = record.get("deposit_id") if record.get("deposit_id") is not None else record.get("id")
        try:
            dep_id = validate_payment_channel_deposit_id(raw_dep_id)
        except ValueError as exc:
            raise _validation_error("invalid_deposit_id", "Invalid payment channel deposit_id.") from exc

        raw_ch_id = record.get("payment_channel_id")
        ch_id: str | None = None
        if raw_ch_id is not None:
            try:
                ch_id = validate_payment_channel_id(raw_ch_id)
            except ValueError as exc:
                raise _validation_error("invalid_payment_channel_id", "Invalid payment_channel_id.") from exc

        currency = record.get("currency")
        if not isinstance(currency, str) or not is_crypto_currency(currency):
            raise _validation_error("invalid_currency", "Channel deposit requires a supported crypto currency.")

        network = record.get("network")
        if not isinstance(network, str) or not is_payment_channel_network(network):
            raise _validation_error(
                "invalid_network",
                "Unsupported Payment Channel network (NEAR and SUI are deposit-only).",
            )
        if not is_asset_compatible_with_network(currency, network, for_withdrawal=True):
            raise _validation_error(
                "incompatible_asset_network",
                "Channel deposit currency is incompatible with the specified Payment Channel network.",
            )

        raw_cid = record.get("chain_id")
        chain_id: int | None = None
        if raw_cid is not None:
            if not is_valid_chain_id(raw_cid, is_test=env_bool):
                raise _validation_error(
                    "invalid_chain_id",
                    "Channel deposit chain_id is invalid for the environment.",
                )
            if not is_network_chain_id_compatible(network, raw_cid, is_test=env_bool):
                raise _validation_error(
                    "incompatible_network_chain_id",
                    "Channel deposit chain_id does not match network.",
                )
            chain_id = raw_cid

        # Validate ALL present monetary fields so numeric gross/fee/net is never silently ignored.
        for mon_key in ("amount", "gross", "fee", "net"):
            if mon_key in record and record[mon_key] is not None:
                mon_val = record[mon_key]
                if not isinstance(mon_val, str) or not is_valid_non_negative_decimal_amount(mon_val):
                    raise _validation_error(
                        "invalid_amount",
                        f"Channel deposit field '{mon_key}' must be a canonical non-negative decimal string (never float).",
                    )
        raw_amount = record.get("amount") if record.get("amount") is not None else record.get("gross")
        if not isinstance(raw_amount, str) or not is_valid_non_negative_decimal_amount(raw_amount):
            raise _validation_error(
                "invalid_amount",
                "Channel deposit amount must be a canonical non-negative decimal string (never float).",
            )

        status = record.get("status")
        if not isinstance(status, str) or status not in _DEPOSIT_STATUS_SET:
            raise _validation_error(
                "invalid_deposit_status",
                "Channel deposit status must be 'confirming', 'reorged', or 'confirmed'.",
            )
        expected_final = status == "confirmed"
        raw_is_final = record.get("is_final")
        if raw_is_final is not None:
            if not isinstance(raw_is_final, bool) or raw_is_final != expected_final:
                raise _validation_error(
                    "inconsistent_is_final",
                    "Channel deposit is_final must strictly equal (status == 'confirmed').",
                )
        is_final = expected_final

        raw_tx = record.get("tx_hash") if record.get("tx_hash") is not None else record.get("transaction_hash")
        tx_hash = _scrub_opt_text(raw_tx, redactor=self._redactor, max_len=256)

        raw_blocked = blocked_reason if blocked_reason is not None else record.get("blocked_reason")
        if raw_blocked is None and isinstance(record.get("blocked"), Mapping):
            raw_blocked = record["blocked"].get("reason")
        clean_blocked = _scrub_opt_text(raw_blocked, redactor=self._redactor, max_len=256)

        fallback_sec: int | None = None
        for ts_key in ("confirmed_at", "occurred_at", "updated_at", "created_at"):
            cand = record.get(ts_key)
            if cand is not None:
                fallback_sec = cand
                break
        ts_ms = _normalize_timestamp_ms(timestamp_ms, fallback_seconds=fallback_sec, clock=self._clock)

        finality_reason = "enqueued"
        if track_finality:
            can_apply, finality_reason = self._deposit_tracker.can_apply(env, dep_id, status)
            if not can_apply:
                return TabletAppendResult(enqueued=False, device=device, reason=finality_reason)

        row = (
            _scrub_opt_text(dep_id, redactor=self._redactor, max_len=128),
            _scrub_opt_text(ch_id, redactor=self._redactor, max_len=128),
            currency,
            asset_kind(currency),
            network,
            chain_id,
            raw_amount,
            status,
            is_final,
            tx_hash,
            clean_blocked,
        )
        self._enqueue_row(device, CHANNEL_DEPOSIT_SCHEMA, ts_ms, row)
        if track_finality and commit_finality:
            self._deposit_tracker.record(env, dep_id, status)
        return TabletAppendResult(enqueued=True, device=device, reason=finality_reason)

    def add_pos_event(
        self,
        event: Any,
        *,
        applied: bool = True,
        reconcile_reason: str = "applied",
        timestamp_ms: int | None = None,
        is_test: bool | None = None,
    ) -> TabletAppendResult:
        """Validate, scrub, and buffer a POS / merchant webhook telemetry event row."""
        if not isinstance(applied, bool):
            raise _validation_error("invalid_pos_event", "applied must be a strict bool.")
        if isinstance(event, Mapping):
            raw_event_id = event.get("event_id")
            raw_event_type = event.get("event_type")
            raw_occurred = event.get("occurred_at")
            raw_is_test = event.get("is_test")
            if raw_is_test is None and isinstance(event.get("data"), Mapping):
                raw_is_test = event["data"].get("is_test")
        else:
            raw_event_id = getattr(event, "event_id", None)
            raw_event_type = getattr(event, "event_type", None)
            raw_occurred = getattr(event, "occurred_at", None)
            raw_is_test = getattr(event, "is_test", None)

        try:
            event_id = validate_resource_id(raw_event_id, field_name="event_id")
        except ValueError as exc:
            raise _validation_error("invalid_event_id", "Invalid webhook event_id.") from exc

        if not isinstance(raw_event_type, str) or raw_event_type not in _WEBHOOK_EVENT_SET:
            raise _validation_error("unsupported_event_type", "Unsupported Paymos webhook event_type.")

        if raw_is_test is not None and not isinstance(raw_is_test, bool):
            raise _validation_error("invalid_is_test", "POS event is_test must be a strict bool.")
        if is_test is not None and raw_is_test is not None and is_test != raw_is_test:
            raise _validation_error("environment_mismatch", "POS event is_test contradicts explicit is_test.")
        eff_is_test = raw_is_test if raw_is_test is not None else is_test
        env = self._resolve_env(eff_is_test)
        env_bool = env == "sandbox"

        device = build_pos_events_device_path(environment=env, database=self._database)
        occurred_ms = _normalize_timestamp_ms(
            timestamp_ms,
            fallback_seconds=raw_occurred,
            clock=self._clock,
        )
        clean_reason = _scrub_opt_text(reconcile_reason, redactor=self._redactor, max_len=128) or "applied"

        row = (
            _scrub_opt_text(event_id, redactor=self._redactor, max_len=128),
            raw_event_type,
            occurred_ms,
            env_bool,
            applied,
            clean_reason,
        )
        self._enqueue_row(device, POS_EVENT_SCHEMA, occurred_ms, row)
        return TabletAppendResult(enqueued=True, device=device, reason="enqueued")

    def build_tablets(self, *, clear: bool = True) -> list[IoTDBTablet]:
        """Build sorted, row- and byte-bounded ``IoTDBTablet`` batches across all buffered devices."""
        tablets: list[IoTDBTablet] = []
        for device in sorted(self._buffers.keys()):
            schema, raw_rows = self._buffers[device]
            if not raw_rows:
                continue
            sorted_rows = sorted(raw_rows, key=lambda item: (item[0], item[1]))
            current_chunk: list[tuple[int, int, tuple[Any, ...]]] = []
            for item in sorted_rows:
                candidate = current_chunk + [item]
                if len(candidate) > self._max_batch_rows:
                    tablets.append(
                        _build_chunk_tablet(
                            device=device,
                            schema=schema,
                            rows=current_chunk,
                            is_aligned=self._is_aligned,
                        )
                    )
                    current_chunk = [item]
                    continue
                probe = _build_chunk_tablet(
                    device=device,
                    schema=schema,
                    rows=candidate,
                    is_aligned=self._is_aligned,
                )
                if len(probe.to_rest_v2_json().encode("utf-8")) > self._max_payload_bytes:
                    if not current_chunk:
                        raise _validation_error(
                            "row_exceeds_payload_limit",
                            "Single IoTDB telemetry row exceeds max_payload_bytes.",
                        )
                    tablets.append(
                        _build_chunk_tablet(
                            device=device,
                            schema=schema,
                            rows=current_chunk,
                            is_aligned=self._is_aligned,
                        )
                    )
                    current_chunk = [item]
                else:
                    current_chunk = candidate
            if current_chunk:
                tablets.append(
                    _build_chunk_tablet(
                        device=device,
                        schema=schema,
                        rows=current_chunk,
                        is_aligned=self._is_aligned,
                    )
                )
        if clear:
            self._buffers.clear()
        return tablets

    def flush_to(self, sink: Any) -> list[Any]:
        """Build bounded tablets and write them sequentially to ``sink.write_tablet(...)``."""
        tablets = self.build_tablets(clear=False)
        results: list[Any] = []
        for tablet in tablets:
            results.append(sink.write_tablet(tablet))
        self._buffers.clear()
        return results

    def clear(self) -> None:
        self._buffers.clear()
