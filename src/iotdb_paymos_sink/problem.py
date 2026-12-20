"""RFC 9457 Problem Details parser, sanitizer, and Paymos exception hierarchy.

Security invariants:
- Every field is sanitized through ``sanitize_for_display`` / ``redact_and_truncate`` so
  API keys, secrets, auth headers, webhook signatures, and terminal escapes NEVER leak
  into logs, exceptions, HTTP responses, or IoTDB telemetry records.
- Validates explicit ``type`` URIs strictly against the Paymos error-codes allowlist,
  falling back fail-closed to ``"about:blank"`` whenever an untrusted URI is supplied.
- Never embeds raw Python exception messages or stack traces into RFC 9457 ``detail`` strings.
- Validates ``errors`` entries defensively without unchecked indexing or secret echoing.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .catalog import (
    HTTP_STATUS_TITLES,
    PROBLEM_CONTENT_TYPE,
    PROBLEM_TYPE_PREFIX,
    http_error_category,
)
from .redactor import (
    contains_lone_surrogate,
    contains_secret_or_credential,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
)

__all__ = (
    "MAX_DETAIL_LENGTH",
    "MAX_FIELD_ERRORS",
    "MAX_FIELD_MESSAGE_LENGTH",
    "MAX_FIELD_NAME_LENGTH",
    "MAX_PROBLEM_BODY_BYTES",
    "FieldError",
    "PaymosAuthError",
    "PaymosConflictError",
    "PaymosError",
    "PaymosIoTDBSinkError",
    "PaymosNetworkError",
    "PaymosNotFoundError",
    "PaymosRateLimitError",
    "PaymosStateError",
    "PaymosValidationError",
    "PaymosWebhookError",
    "ProblemDetails",
    "build_problem_details",
    "parse_problem_details",
    "raise_for_problem",
    "sanitize_problem_type_uri",
)

MAX_DETAIL_LENGTH = 512
MAX_FIELD_ERRORS = 32
MAX_FIELD_NAME_LENGTH = 128
MAX_FIELD_MESSAGE_LENGTH = 256
MAX_PROBLEM_BODY_BYTES = 65_536

_CODE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z", re.ASCII)
_SAFE_TYPE_URI_RE = re.compile(
    r"^https://paymos\.io/docs/errors/codes(?:#[A-Za-z0-9._-]{1,64})?\Z",
    re.ASCII,
)
_SAFE_INSTANCE_RE = re.compile(r"^/[A-Za-z0-9._/@:-]{0,255}\Z", re.ASCII)
_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}\Z", re.ASCII)


@dataclass(frozen=True)
class FieldError:
    """Single RFC 9457 field-level validation error."""

    field: str
    message: str
    code: str | None = None

    def to_dict(self) -> dict[str, str]:
        out: dict[str, str] = {"field": self.field, "message": self.message}
        if self.code:
            out["code"] = self.code
        return out


@dataclass(frozen=True)
class ProblemDetails:
    """Sanitized RFC 9457 Problem Details payload."""

    status: int
    title: str
    detail: str
    type_uri: str = "about:blank"
    code: str = "error"
    instance: str | None = None
    request_id: str | None = None
    retry_after: int | None = None
    errors: tuple[FieldError, ...] = ()
    category: str = "unknown"

    def first_field_error(self) -> FieldError | None:
        """Return the first field error if present, else ``None``."""
        for item in self.errors:
            return item
        return None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "type": self.type_uri,
            "title": self.title,
            "status": self.status,
            "detail": self.detail,
            "code": self.code,
        }
        if self.instance is not None:
            payload["instance"] = self.instance
        if self.request_id is not None:
            payload["request_id"] = self.request_id
        if self.retry_after is not None:
            payload["retry_after"] = self.retry_after
        if self.errors:
            payload["errors"] = [item.to_dict() for item in self.errors]
        return payload

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, separators=(",", ":"))

    @property
    def content_type(self) -> str:
        return PROBLEM_CONTENT_TYPE


def _sanitize_code(raw: object, fallback: str, secrets: Sequence[str] = ()) -> str:
    if isinstance(raw, str):
        candidate = sanitize_for_display(raw, secrets).strip().lower()
        if (
            _CODE_SLUG_RE.fullmatch(candidate)
            and not contains_secret_or_credential(candidate, secrets)
            and redact_secrets(candidate, secrets) == candidate
        ):
            return candidate
    return fallback


def sanitize_problem_type_uri(
    raw: object,
    *,
    code: str | None = None,
    secrets: Sequence[str] = (),
    default_to_code_uri: bool = False,
) -> str:
    """Validate an RFC 9457 ``type`` URI against the strict Paymos allowlist, falling back to ``"about:blank"``.

    Permitted URIs ONLY:
    - ``"about:blank"``
    - ``"https://paymos.io/docs/errors/codes"``
    - ``"https://paymos.io/docs/errors/codes#<slug>"``

    Any untrusted explicit ``raw`` value (such as ``javascript:``, ``data:``, or third-party URLs)
    STRICTLY falls back to ``"about:blank"``. When ``raw is None`` and ``default_to_code_uri=True``,
    synthesizes the canonical Paymos error-codes anchor from a validated ``code`` slug.
    """
    if raw is not None:
        if isinstance(raw, str):
            cleaned = raw.strip()
            if (
                (cleaned == "about:blank" or _SAFE_TYPE_URI_RE.fullmatch(cleaned))
                and not contains_secret_or_credential(cleaned, secrets)
                and redact_secrets(cleaned, secrets) == cleaned
            ):
                return cleaned
        return "about:blank"
    if (
        default_to_code_uri
        and isinstance(code, str)
        and _CODE_SLUG_RE.fullmatch(code)
        and not contains_secret_or_credential(code, secrets)
    ):
        return f"{PROBLEM_TYPE_PREFIX}{code}"
    return "about:blank"


def _sanitize_instance(raw: object, secrets: Sequence[str]) -> str | None:
    if not isinstance(raw, str) or not raw:
        return None
    cleaned = sanitize_for_display(raw, secrets)
    if _SAFE_INSTANCE_RE.fullmatch(cleaned) and redact_secrets(cleaned, secrets) == cleaned:
        return cleaned
    return None


def _sanitize_request_id(raw: object, secrets: Sequence[str]) -> str | None:
    if not isinstance(raw, str) or not raw:
        return None
    cleaned = sanitize_for_display(raw, secrets)
    if _SAFE_REQUEST_ID_RE.fullmatch(cleaned) and redact_secrets(cleaned, secrets) == cleaned:
        return cleaned
    return None


def _sanitize_field_errors(raw: object, secrets: Sequence[str]) -> tuple[FieldError, ...]:
    if not isinstance(raw, list):
        return ()
    out: list[FieldError] = []
    for item in raw[:MAX_FIELD_ERRORS]:
        if isinstance(item, FieldError):
            out.append(
                FieldError(
                    field=redact_and_truncate(item.field, MAX_FIELD_NAME_LENGTH, secrets) or "field",
                    message=redact_and_truncate(item.message, MAX_FIELD_MESSAGE_LENGTH, secrets)
                    or "Invalid value.",
                    code=_sanitize_code(item.code, "", secrets) or None if item.code else None,
                )
            )
        elif isinstance(item, Mapping):
            raw_field = item.get("field") or item.get("name") or item.get("path") or "field"
            raw_msg = item.get("message") or item.get("reason") or item.get("detail") or "Invalid value."
            field_s = (
                redact_and_truncate(str(raw_field), MAX_FIELD_NAME_LENGTH, secrets)
                if isinstance(raw_field, str)
                else "field"
            )
            msg_s = (
                redact_and_truncate(str(raw_msg), MAX_FIELD_MESSAGE_LENGTH, secrets)
                if isinstance(raw_msg, str)
                else "Invalid value."
            )
            raw_code = item.get("code")
            code_s = _sanitize_code(raw_code, "", secrets) if isinstance(raw_code, str) else ""
            out.append(
                FieldError(
                    field=field_s or "field",
                    message=msg_s or "Invalid value.",
                    code=code_s or None,
                )
            )
    return tuple(out)


def build_problem_details(
    status: int,
    *,
    code: str = "error",
    title: str | None = None,
    detail: str | None = None,
    type_uri: str | None = None,
    instance: str | None = None,
    request_id: str | None = None,
    retry_after: int | None = None,
    errors: Sequence[FieldError | Mapping[str, Any]] = (),
    secrets: Sequence[str] = (),
) -> ProblemDetails:
    """Build a sanitized, secret-free RFC 9457 ``ProblemDetails`` value."""
    safe_status = (
        status
        if (isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 599)
        else 500
    )
    safe_code = _sanitize_code(code, f"http_{safe_status}", secrets)
    default_title = HTTP_STATUS_TITLES.get(safe_status, "Request Failed")
    safe_title = (
        redact_and_truncate(title, 128, secrets) if isinstance(title, str) and title.strip() else default_title
    ) or default_title
    safe_detail = (
        redact_and_truncate(detail, MAX_DETAIL_LENGTH, secrets)
        if isinstance(detail, str) and detail.strip()
        else f"Paymos request failed with HTTP {safe_status}."
    ) or f"Paymos request failed with HTTP {safe_status}."
    safe_retry: int | None = None
    if isinstance(retry_after, int) and not isinstance(retry_after, bool) and 0 <= retry_after <= 86_400:
        safe_retry = retry_after
    return ProblemDetails(
        status=safe_status,
        title=safe_title,
        detail=safe_detail,
        type_uri=sanitize_problem_type_uri(
            type_uri,
            code=safe_code,
            secrets=secrets,
            default_to_code_uri=True,
        ),
        code=safe_code,
        instance=_sanitize_instance(instance, secrets),
        request_id=_sanitize_request_id(request_id, secrets),
        retry_after=safe_retry,
        errors=_sanitize_field_errors(list(errors), secrets),
        category=http_error_category(safe_status),
    )


def parse_problem_details(
    status_code: int,
    body: bytes | str | Mapping[str, Any] | None,
    *,
    request_id: str | None = None,
    retry_after: int | None = None,
    secrets: Sequence[str] = (),
) -> ProblemDetails:
    """Parse an API error response into a sanitized RFC 9457 ``ProblemDetails`` object."""
    parsed: Mapping[str, Any] | None = None
    if isinstance(body, Mapping):
        parsed = body
    elif isinstance(body, (bytes, bytearray)):
        if len(body) <= MAX_PROBLEM_BODY_BYTES:
            try:
                decoded = bytes(body).decode("utf-8", errors="strict")
                obj = json.loads(decoded)
                if isinstance(obj, Mapping):
                    parsed = obj
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                parsed = None
    elif isinstance(body, str):
        if len(body.encode("utf-8", errors="replace")) <= MAX_PROBLEM_BODY_BYTES:
            if not contains_lone_surrogate(body):
                try:
                    obj = json.loads(body)
                    if isinstance(obj, Mapping):
                        parsed = obj
                except (json.JSONDecodeError, ValueError):
                    parsed = None

    if parsed is None:
        return build_problem_details(
            status_code,
            code=f"http_{status_code}",
            detail=f"Paymos API returned HTTP {status_code}.",
            request_id=request_id,
            retry_after=retry_after,
            secrets=secrets,
        )

    raw_status = parsed.get("status")
    eff_status = (
        raw_status
        if isinstance(raw_status, int) and not isinstance(raw_status, bool) and 100 <= raw_status <= 599
        else status_code
    )
    has_explicit_type = "type" in parsed and parsed.get("type") is not None
    explicit_type = parsed.get("type") if has_explicit_type else None
    safe_explicit_type = (
        sanitize_problem_type_uri(explicit_type, secrets=secrets, default_to_code_uri=False)
        if has_explicit_type
        else None
    )

    raw_code = parsed.get("code") or parsed.get("error_code")
    if not isinstance(raw_code, str) or not raw_code.strip():
        if (
            isinstance(safe_explicit_type, str)
            and safe_explicit_type.startswith(PROBLEM_TYPE_PREFIX)
        ):
            raw_code = safe_explicit_type[len(PROBLEM_TYPE_PREFIX) :]
    raw_title = parsed.get("title")
    raw_detail = parsed.get("detail") or parsed.get("message")
    raw_instance = parsed.get("instance")
    raw_req_id = parsed.get("request_id") or parsed.get("trace_id") or request_id
    raw_errors = parsed.get("errors")
    field_errors = _sanitize_field_errors(raw_errors, secrets)

    safe_detail: str | None = (
        redact_and_truncate(raw_detail, MAX_DETAIL_LENGTH, secrets)
        if isinstance(raw_detail, str) and raw_detail.strip()
        else None
    )

    return build_problem_details(
        eff_status,
        code=raw_code if isinstance(raw_code, str) else f"http_{eff_status}",
        title=raw_title if isinstance(raw_title, str) else None,
        detail=safe_detail,
        type_uri=safe_explicit_type if has_explicit_type else None,
        instance=raw_instance if isinstance(raw_instance, str) else None,
        request_id=raw_req_id if isinstance(raw_req_id, str) else None,
        retry_after=retry_after,
        errors=field_errors,
        secrets=secrets,
    )


class PaymosError(Exception):
    """Base sanitized exception carrying structured RFC 9457 ``ProblemDetails``."""

    def __init__(self, problem: ProblemDetails) -> None:
        self.problem = problem
        summary = f"[{problem.status} {problem.code}] {problem.title}: {problem.detail}"
        super().__init__(sanitize_for_display(summary))

    @property
    def status(self) -> int:
        return self.problem.status

    @property
    def code(self) -> str:
        return self.problem.code


class PaymosAuthError(PaymosError):
    """HTTP 401/403 authentication or authorization failure."""


class PaymosValidationError(PaymosError):
    """HTTP 400/422 or client-side validation failure."""


class PaymosNotFoundError(PaymosError):
    """HTTP 404 resource not found failure."""


class PaymosConflictError(PaymosError):
    """HTTP 409 conflict or illegal state transition failure."""


class PaymosStateError(PaymosConflictError):
    """Monotonic invoice state or reconciliation invariant violation."""


class PaymosIoTDBSinkError(PaymosError):
    """Apache IoTDB REST v2 or native Session telemetry sink failure."""


class PaymosRateLimitError(PaymosError):
    """HTTP 429 rate-limit failure."""


class PaymosNetworkError(PaymosError):
    """Transport, DNS, TLS, SSRF-guard, or timeout failure."""


class PaymosWebhookError(PaymosError):
    """Webhook framing, signature, timestamp, or payload validation failure."""


def raise_for_problem(problem: ProblemDetails) -> None:
    """Raise the most specific ``PaymosError`` subclass for ``problem``."""
    status = problem.status
    if status in (401, 403):
        raise PaymosAuthError(problem)
    if status == 404:
        raise PaymosNotFoundError(problem)
    if status == 409:
        raise PaymosConflictError(problem)
    if status == 429:
        raise PaymosRateLimitError(problem)
    if status in (400, 422):
        raise PaymosValidationError(problem)
    raise PaymosError(problem)
