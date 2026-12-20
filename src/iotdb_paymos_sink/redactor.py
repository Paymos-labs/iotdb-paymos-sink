"""Strictly O(N) fail-closed secret redactor, key masker, and ECMA-48 ANSI/control scrubber.

Security invariants:
- Strictly linear-time O(N) character scanners with zero catastrophic regex backtracking.
- UTF-8-safe control-string scanning (preserving multi-byte Unicode such as ``Übung``,
  ``Straße``, ``😀``, ``Привет``, ``支付`` while still detecting standalone C1 controls).
- Monotonic OSC and ST watermarks guarantee O(N) performance on adversarial 7-bit and
  8-bit C1 CSI, OSC, DCS/SOS/PM/APC, nF ESC, VT100, and 2-byte ESC floods (26 KB
  ``all_5_plus_vt`` and ``all_5_plus_vt_6pct`` complete well under 100ms).
- Complete ``Esc2`` equivalence modes (``all``, ``non_ident``, ``vt100``, ``non_alpha``),
  emitting ``all`` whenever ``has_2byte_ident`` is true (including ``\\x1bP``/``\\x1bX``
  paired with ``\\x1bM``/``\\x1bE``/``\\x1bc``) and ``non_ident`` in selective and full
  control-string unwrap modes (Modes 3d/4/5) whenever VT100 ``\\x1b7``/``\\x1b8`` is present.
- 5-bit selective control-string unwrapping with ``strip_intro_2byte=True`` for all
  5 kinds ``[OSC, DCS, SOS, PM, APC]`` and ``strip_intro_2byte=False`` for
  ``[APC, DCS, SOS]``.
- Zero intermediate-pass skipping: processes ALL base decode passes from ``r_end``
  down to ``r_start`` so intermediate-pass secrets inside constant-event runs are
  always caught.
- Full ``(text, orig_starts, orig_ends, bs_level)`` view deduplication prevents
  boundary-gap suppression across coexisting control-string kinds.
- Cumulative ``decode_passes`` + ``rem_passes`` tracking fails closed to ``"[REDACTED]"``
  whenever multi-pass ANSI-split decoding exceeds ``MAX_DECODE_PASSES`` (7..12 passes).
- Bounded follow-up strip queue catches post-strip decoded ANSI/control splices
  (e.g. ``s\\x1b[31m%1\\x1b[31mb[31m...``).
- Fail-closed view cap returns ``"[REDACTED]"`` whenever ``MAX_TOTAL_VIEWS`` or
  ``MAX_FOLLOW_UP_STRIPS`` is exceeded.
- Preceding bare ``\\x1b`` absorption + ``[REDACTED]`` CSI guard eliminates ``\\x1b[R`` fusion.
- Scoped O(N) quote-nesting stack with strict English contractions, plural possessives,
  odd/even backslash run depths, raw-only newline reset, and ``basic``/``bearer``-only
  RFC 9110 ``tchar`` challenge parameter preservation.
- O(N) Aho-Corasick explicit secret matcher across CRLF/CR/LF/1-space/2-space, JSON,
  ``\\/``, percent-encoded, and control-scrubbed variants.
"""

from __future__ import annotations

import json
import re
from array import array
from bisect import bisect_right
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

__all__ = (
    "CHALLENGE_PARAM_NAMES",
    "CREDENTIAL_PREFIXES",
    "MAX_CREDENTIAL_LENGTH",
    "MAX_DECODE_PASSES",
    "MAX_DERIVED_VIEW_CHARS",
    "MAX_FOLLOW_UP_STRIPS",
    "MAX_NESTED_SGR_DEPTH",
    "MAX_REDACT_OBJECT_DEPTH",
    "MAX_REDACT_OBJECT_NODES",
    "MAX_TOTAL_VIEWS",
    "MIN_EXPLICIT_SECRET_LENGTH",
    "REDACTED",
    "SENSITIVE_HEADER_NAMES",
    "KeyEnvironment",
    "KeyMetadata",
    "KeyRole",
    "PaymosRedactor",
    "classify_api_key",
    "contains_anchored_secret_prefix",
    "contains_control_char",
    "contains_lone_surrogate",
    "contains_non_widget_secret_prefix",
    "contains_secret_or_credential",
    "contains_whitespace_or_control",
    "decode_escaped_variants",
    "is_clean_allowing_widget_token",
    "mask_key",
    "redact_and_truncate",
    "redact_header_value",
    "redact_object",
    "redact_secrets",
    "sanitize_for_display",
    "scrub_control_chars",
    "validate_api_secret",
    "validate_credential_pair",
    "validate_webhook_secret",
)

REDACTED = "[REDACTED]"
MIN_EXPLICIT_SECRET_LENGTH = 6
MAX_CREDENTIAL_LENGTH = 256
MAX_DECODE_PASSES = 6
MAX_NESTED_SGR_DEPTH = 65_536
MAX_REDACT_OBJECT_DEPTH = 16
MAX_REDACT_OBJECT_NODES = 10_000
MAX_TOTAL_VIEWS = 4096
MAX_FOLLOW_UP_STRIPS = 64
MAX_DERIVED_VIEW_CHARS = 12_000_000

CREDENTIAL_PREFIXES: tuple[str, ...] = (
    "pk_live_",
    "pk_test_",
    "rk_live_",
    "rk_test_",
    "sk_live_",
    "sk_test_",
    "rs_live_",
    "rs_test_",
    "whsec_",
    "wgt_",
)

_SHORT_ANCHORED_PREFIXES: tuple[str, ...] = (
    "pk_",
    "rk_",
    "sk_",
    "rs_",
    "whsec_",
    "wgt_",
)
_SHORT_ANCHORED_PREFIXES_NO_WIDGET: tuple[str, ...] = (
    "pk_",
    "rk_",
    "sk_",
    "rs_",
    "whsec_",
)

_API_KEY_RE = re.compile(r"^(pk|rk)_(live|test)_([!-9;-~]+)\Z", re.ASCII)
_API_SECRET_RE = re.compile(r"^sk_(live|test)_([\x21-\x7e]+)\Z", re.ASCII)
_WEBHOOK_SECRET_RE = re.compile(r"^whsec_[\x21-\x7e]+\Z", re.ASCII)

_DISALLOWED_WEBHOOK_SECRET_PREFIXES: tuple[str, ...] = (
    "pk_live_",
    "pk_test_",
    "pk_",
    "rk_live_",
    "rk_test_",
    "rk_",
    "sk_live_",
    "sk_test_",
    "sk_",
    "rs_live_",
    "rs_test_",
    "rs_",
    "wgt_live_",
    "wgt_test_",
    "wgt_",
)
_BARE_WEBHOOK_SECRET_PREFIXES: frozenset[str] = frozenset(
    {"whsec_", "whsec_" + "live_", "whsec_" + "test_"}
)

CHALLENGE_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "realm",
        "charset",
        "error",
        "error_description",
        "error_uri",
        "scope",
        "qop",
        "nonce",
        "stale",
        "domain",
        "opaque",
        "userhash",
        "algorithm",
    }
)

SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-webhook-signature",
        "cookie",
        "set-cookie",
    }
)

_SENSITIVE_OBJECT_KEY_RE = re.compile(
    r"(?:secret|token|password|passwd|authorization|signature|api[-_]?key|private[-_]?key|webhook[-_]?secret|cookie)",
    re.IGNORECASE | re.ASCII,
)
# Exact domain plural keys (e.g. PaymentChannel network `tokens: ["USDT", "USDC"]`) are asset lists, not secrets.
_NON_SENSITIVE_OBJECT_KEYS: frozenset[str] = frozenset({"tokens"})


def _is_sensitive_object_key(key: str) -> bool:
    k_norm = key.strip().lower()
    if k_norm in _NON_SENSITIVE_OBJECT_KEYS:
        return False
    return k_norm in SENSITIVE_HEADER_NAMES or _SENSITIVE_OBJECT_KEY_RE.search(key) is not None

_WIDGET_PREFIX_REPLACE_RE = re.compile(r"(^|[^A-Za-z0-9])wgt_", re.IGNORECASE | re.ASCII)

_MAX_CHALLENGE_PARAM_LEN = max(len(p) for p in CHALLENGE_PARAM_NAMES)
_MAX_CHALLENGE_VALUE_LEN = 128
_MAX_UNQUOTED_CHALLENGE_VAL_LEN = 64
_MAX_ESC_NF_INTERMEDIATES = 16
_REDACTED_UPPER = REDACTED.upper()
_REPLACEMENT_CHAR = "\ufffd"

# 2-byte ECMA-48 ESC handling modes (bitmask over ident class 1=7/8, 2=other digits, 3=alpha)
_ESC2_NON_IDENT = 0  # mask 0b0000: strip ONLY non-ident 2-byte ESC (preserve 7/8, digits, alpha)
_ESC2_VT100 = 1      # mask 0b0010: strip non-ident + VT100 7/8 (preserve other digits, alpha)
_ESC2_NON_ALPHA = 2  # mask 0b0110: strip non-ident + 7/8 + other digits (preserve alpha)
_ESC2_ALL = 3        # mask 0b1110: strip ALL 2-byte ECMA-48 ESC (incl. alpha)

_ESC2_MASKS: tuple[int, ...] = (0b0000, 0b0010, 0b0110, 0b1110)

# Control-string stripping modes
_CS_STRIP_NONE = 0
_CS_STRIP_SELECTIVE = 1
_CS_STRIP_ALL = 2

# 5-bit control-string kind bitmask
_CS_KIND_NONE = 0
_CS_KIND_OSC = 1 << 0  # \x1b] / 0x9D
_CS_KIND_DCS = 1 << 1  # \x1bP / 0x90
_CS_KIND_SOS = 1 << 2  # \x1bX / 0x98
_CS_KIND_PM = 1 << 3   # \x1b^ / 0x9E
_CS_KIND_APC = 1 << 4  # \x1b_ / 0x9F

_NON_APC_CS_KINDS: tuple[int, ...] = (
    _CS_KIND_OSC,
    _CS_KIND_DCS,
    _CS_KIND_SOS,
    _CS_KIND_PM,
)
_KEEP_INTRO_CHAR_CS_KINDS: tuple[int, ...] = (
    _CS_KIND_DCS,
    _CS_KIND_SOS,
)

_QUOTE_RAW = 0
_QUOTE_DECODED = 1
_QUOTE_ESCAPED = 2

_CREDENTIAL_DELIMITERS = frozenset(
    {
        '"',
        "'",
        "`",
        "<",
        ">",
        ",",
        ";",
        "(",
        ")",
        "[",
        "]",
        "{",
        "}",
        "\\",
        "&",
    }
)
_AUTH_SEPARATORS = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c", "+"})
_V1_WHITESPACE = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c"})

_AUTH_PROSE_STOPWORDS = frozenset(
    {
        "authentication",
        "authorization",
        "basic",
        "bearer",
        "credentials",
        "credential",
        "token",
        "tokens",
        "header",
        "headers",
        "scheme",
        "signature",
        "signing",
        "secret",
        "verification",
        "digest",
        "oauth",
        "validation",
        "setup",
        "mode",
        "access",
        "auth",
        "request",
        "payload",
        "mismatch",
        "missing",
        "invalid",
        "required",
        "failed",
        "error",
        "paymos",
        "expired",
        "revoked",
        "refreshed",
        "format",
        "type",
        "prefix",
        "length",
        "status",
        "exceeds",
    }
)
_MAX_AUTH_PROSE_LEN = max(len(w) for w in _AUTH_PROSE_STOPWORDS)

_CHALLENGE_VALUE_BAD_START = frozenset(
    {" ", "\t", "\n", "\r", ",", ";", ":", "}", "]", ")", '"', "'", "\\", "<", ">", "&"}
)
_CHALLENGE_AFTER_CLOSE_OK = frozenset(
    {" ", "\t", "\n", "\r", ",", ";", ")", "]", "}", '"', "'"}
)


def _is_challenge_after_close_ok(s: str, pos: int, n: int) -> bool:
    if pos >= n:
        return True
    c = s[pos]
    if c in _CHALLENGE_AFTER_CLOSE_OK:
        return True
    if c == ".":
        # Allow sentence-ending period followed by EOF, whitespace, or closing punctuation,
        # while rejecting glued credential suffixes like `"Paymos".secret123`.
        nxt = pos + 1
        return nxt >= n or s[nxt] in _CHALLENGE_AFTER_CLOSE_OK
    return False
_RFC9110_UNQUOTED_TCHAR_EXTRA = frozenset("!#$%&'*-^_`|~")
_JSON_CONTROL_ESCAPES: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
}
_RAW_C1_SEQUENCE_BYTES = frozenset({0x90, 0x98, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F})
_C1_CONTROL_STRING_INTRODUCERS = frozenset({0x90, 0x98, 0x9D, 0x9E, 0x9F})
_CREDENTIAL_FIRST_CHARS = frozenset("pPrRsSwW")
_AUTH_SCHEME_FIRST_CHARS = frozenset("hHbBtTdDoO")

_BUILTIN_TRIGGER_RE = re.compile(r"[\\\%prswbthvdo]|://", re.IGNORECASE | re.ASCII)
_CTRL_OR_ESCAPE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff\\%]")
_ANY_CTRL_ONLY_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]")
_DECODABLE_ESCAPE_LEAD_RE = re.compile(
    r"%[0-9A-Fa-f]{2}|\\+(?:[\"'/nrtbf]|[xX][0-9A-Fa-f]{2}|[uU](?:[0-9A-Fa-f]{4}|\{))",
    re.ASCII,
)
_STRIP_CTRL_CLASS = r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]"
_NON_STRIP_CTRL_CLASS = r"[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]"
_POTENTIAL_STRIP_ESC_RE = re.compile(
    rf"%(?:{_NON_STRIP_CTRL_CLASS}?{_STRIP_CTRL_CLASS})"
    rf"|(?<!\x1b)\\(?:[uU]\{{|[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]{{0,12}}{_STRIP_CTRL_CLASS})",
    re.DOTALL,
)
_SCRUB_SKIP_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")
_HAS_ANSI_RE = re.compile(r"[\x1b\x90\x98\x9b\x9d\x9e\x9f]")
_INCOMPLETE_ANSI_PREFIX = (
    r"(?:\x1b(?:\[[\x30-\x3f]*[\x20-\x2f]*|[\x20-\x2f]+)?|\x9b[\x30-\x3f]*[\x20-\x2f]*)"
)
_VT_REFUSE_CTRL_CLASS = (
    r"\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x8f\x91-\x97\x99\x9a\x9c\u2028\u2029\ufffd\ud800-\udfff"
)
_VT_REFUSE_CTRL_NO_BEL_CLASS = (
    r"\x00-\x06\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x8f\x91-\x97\x99\x9a\x9c\u2028\u2029\ufffd\ud800-\udfff"
)
_SCRUB_VT_CTRL_CLASS = (
    r"\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x8f\x91-\x97\x99\x9a\x9c\ud800-\udfff"
)
_SCRUB_VT_CTRL_NO_BEL_CLASS = (
    r"\x00-\x06\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x8f\x91-\x97\x99\x9a\x9c\ud800-\udfff"
)
_HAS_VT_REFUSION_RE = re.compile(
    rf"{_INCOMPLETE_ANSI_PREFIX}[{_VT_REFUSE_CTRL_CLASS}]"
)
_HAS_SCRUB_VT_REFUSION_RE = re.compile(
    rf"{_INCOMPLETE_ANSI_PREFIX}[{_SCRUB_VT_CTRL_CLASS}]"
)
_HAS_NESTED_CSI_RE = re.compile(
    rf"{_INCOMPLETE_ANSI_PREFIX}(?:\x1b[\[\]PX^_\x20-\x2f0-9:;<=>?@A-OQ-WYZa-z\\`{{|}}~]|[\x90\x98\x9b\x9d\x9e\x9f])"
)
_MAX_VT_REFUSION_PASSES = 8


def _build_refusion_regex(ctrl_class: str, ctrl_no_bel_class: str) -> re.Pattern[str]:
    return re.compile(
        rf"(?:\x1b[{ctrl_no_bel_class}]*\]|\x9d)[^\x07\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x07|\x1b[{ctrl_no_bel_class}]*\\|\x9c)"
        rf"|(?:\x1b[{ctrl_class}]*[PX^_]|[\x90\x98\x9e\x9f])[^\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x1b[{ctrl_class}]*\\|\x9c)"
        rf"|(?:\x1b[{ctrl_class}]*\[(?!REDACTED\])|\x9b)[\x30-\x3f{ctrl_class}]*"
        rf"(?:[\x20-\x2f][\x20-\x2f{ctrl_class}]*)?(?:(?=\[REDACTED\])|[\x40-\x7e])"
        rf"|\x1b[\x20-\x2f]{{1,16}}(?:(?=\[REDACTED\])|[\x30-\x7e])"
        rf"|\x1b[0-9:;<=>?@A-OQ-WYZa-z`{{|}}~]"
        rf"|[{ctrl_no_bel_class}]+"
    )


_INNER_REFUSION_RE = _build_refusion_regex(_VT_REFUSE_CTRL_CLASS, _VT_REFUSE_CTRL_NO_BEL_CLASS)
_SCRUB_REFUSION_RE = _build_refusion_regex(_SCRUB_VT_CTRL_CLASS, _SCRUB_VT_CTRL_NO_BEL_CLASS)
_HTTP_HEADER_LINE_START_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,63}[ \t]*:", re.ASCII)
_HAS_NON_ANSI_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x8f\x91-\x97\x99\x9a\x9c\u2028\u2029\ufffd\ud800-\udfff]"
)
_NON_ANSI_CTRL_RUN_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x8f\x91-\x97\x99\x9a\x9c\u2028\u2029\ufffd\ud800-\udfff]+"
)
_HAS_C1_CTRL_RE = re.compile(r"[\x90\x98\x9b\x9d\x9e\x9f]")
_HAS_ESC2_OTHER_DIGIT_RE = re.compile(r"\x1b[0-69]")
_HAS_ESC2_ALPHA_RE = re.compile(r"\x1b[A-OQ-WYZa-z]")
_HAS_SWALLOWABLE_FINAL_RE = re.compile(
    r"(?:\x1b\[(?!REDACTED\])|\x9b)(?:[\x30-\x3f]*[\x20-\x2f]+|(?:[\x30-\x39]*[\x3a-\x3f])+)?(?=[A-Za-z_])"
    r"|\x1b[\x20-\x2f]{1,16}(?=[0-9A-Za-z_])"
)
_CLEAN_BUILTIN_RE = re.compile(
    r"(?:pk|rk|sk|rs|whsec|wgt)_|bearer|basic|token|hmac-sha256|digest|oauth|://|v1['\"]?[\t\n\r\x0b\x0c ]*[=:]",
    re.IGNORECASE | re.ASCII,
)
_CREDENTIAL_CANDIDATE_RE = re.compile(
    r"(?:(?:pk|rk|sk|rs)_(?:live|test)|whsec|wgt)_",
    re.IGNORECASE | re.ASCII,
)
_AUTH_CANDIDATE_RE = re.compile(
    r"(?:bearer|basic|token|hmac-sha256|digest|oauth)[\t\n\r\x0b\x0c +:]+",
    re.IGNORECASE | re.ASCII,
)
_V1_HEAD_RE = re.compile(
    r"v1['\"]?[\t\n\r\x0b\x0c ]*[=:][\t\n\r\x0b\x0c ]*['\"]?",
    re.IGNORECASE | re.ASCII,
)
_V1_TRAILING_KEY_RE = re.compile(
    r"(?:^|[^0-9A-Za-z])v1['\"]?\Z",
    re.IGNORECASE | re.ASCII,
)
_V1_CANDIDATE_RE = re.compile(
    r"v1['\"]?[\t\n\r\x0b\x0c ]*[=:][\t\n\r\x0b\x0c ]*(?:['\"][\t\n\r\x0b\x0c ]*)?[0-9A-Fa-f]{16}",
    re.IGNORECASE | re.ASCII,
)
_CS_BODY_HAS_ESC_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x0a\x0d\x1b\x90\x98\x9b-\x9f%\\]*[%\\][^\x07\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x07|\x1b\\|\x9c)"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x0a\x0d\x1b\x90\x98\x9b-\x9f%\\]*[%\\][^\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x1b\\|\x9c)"
    r"|\x1b[\x20-\x2f]{0,16}[%]"
)
_EXEMPT_CHALLENGE_NAMES_ALT = "|".join(sorted(CHALLENGE_PARAM_NAMES, key=len, reverse=True))
_EXEMPT_CLEAN_AUTH_RE = re.compile(
    rf"(?:^|(?<=[\t\n\r ]))(?i:bearer|basic|token|hmac-sha256|digest|oauth)[\t\n\r ]+"
    rf"(?:(?:{_EXEMPT_CHALLENGE_NAMES_ALT})=(?:\"[^\x00-\x1f\x7f-\x9f\"\\{{}}\[\]]{{1,128}}\"|'[^\x00-\x1f\x7f-\x9f'\\{{}}\[\]]{{1,128}}'|[A-Za-z0-9!#$%&'*\-^_`|~]{{1,64}})|[A-Za-z]{{2,32}})"
    r"(?=$|[\t\n\r ,;)]|\.(?:$|[\t\n\r ,;)\]}'\"]))",
    re.ASCII,
)
_EXEMPT_DQ_CHALLENGE_BODY = (
    rf"(?:^|(?<=[\t\n\r ]))(?i:bearer|basic|digest|oauth)[\t\n\r ]+"
    rf"(?:{_EXEMPT_CHALLENGE_NAMES_ALT})=\""
    r"[\x21\x23-\x25\x28\x2a-\x2b\x2d-\x39\x3d\x3f-\x5a\x5e-\x7a\x7c\x7e]"
    r"[\x20\x21\x23-\x5a\x5e-\x7a\x7c\x7e]{0,126}\""
)
_EXEMPT_DQ_CHALLENGE_ANYEND_RE = re.compile(
    _EXEMPT_DQ_CHALLENGE_BODY + r"(?=$|[\t\n\r ,;)]|\.(?:$|[\t\n\r ,;)\]}'\"]))",
    re.ASCII,
)
_EXEMPT_DQ_CHALLENGE_NONEND_RE = re.compile(
    _EXEMPT_DQ_CHALLENGE_BODY + r"(?=[\t\n\r ,;)]|\.(?:$|[\t\n\r ,;)\]}'\"]))",
    re.ASCII,
)
_PRESERVE_NONE = 0
_PRESERVE_ALL_IDENT = 1
_CRED_PREFIXES_BY_FIRST: dict[str, tuple[str, ...]] = {
    "p": ("pk_live_", "pk_test_"),
    "r": ("rk_live_", "rk_test_", "rs_live_", "rs_test_"),
    "s": ("sk_live_", "sk_test_"),
    "w": ("whsec_", "wgt_"),
}
_AUTH_PREFIXES_BY_FIRST: dict[str, tuple[str, ...]] = {
    "b": ("bearer", "basic"),
    "t": ("token",),
    "h": ("hmac-sha256",),
    "d": ("digest",),
    "o": ("oauth",),
}
_TOKEN_LEAD_FIRST_CHARS: frozenset[str] = frozenset("prswbthvdo")

# Exact per-prefix / per-scheme character-set bitmask table for sound pre-strip pruning.
_TRIGGER_BIT_BY_ORD: tuple[int, ...] = tuple(
    {
        ord("_"): 1 << 0,
        ord("1"): 1 << 1,
        ord("="): 1 << 2,
        ord("-"): 1 << 3,
        ord("a"): 1 << 4, ord("A"): 1 << 4,
        ord("b"): 1 << 5, ord("B"): 1 << 5,
        ord("c"): 1 << 6, ord("C"): 1 << 6,
        ord("e"): 1 << 7, ord("E"): 1 << 7,
        ord("g"): 1 << 8, ord("G"): 1 << 8,
        ord("h"): 1 << 9, ord("H"): 1 << 9,
        ord("i"): 1 << 10, ord("I"): 1 << 10,
        ord("k"): 1 << 11, ord("K"): 1 << 11,
        ord("l"): 1 << 22, ord("L"): 1 << 22,
        ord("m"): 1 << 12, ord("M"): 1 << 12,
        ord("n"): 1 << 13, ord("N"): 1 << 13,
        ord("o"): 1 << 14, ord("O"): 1 << 14,
        ord("p"): 1 << 15, ord("P"): 1 << 15,
        ord("r"): 1 << 16, ord("R"): 1 << 16,
        ord("s"): 1 << 17, ord("S"): 1 << 17,
        ord("t"): 1 << 18, ord("T"): 1 << 18,
        ord("v"): 1 << 19, ord("V"): 1 << 19,
        ord("w"): 1 << 20, ord("W"): 1 << 20,
        ord(":"): 1 << 21,
        ord("d"): 1 << 23, ord("D"): 1 << 23,
        ord("u"): 1 << 24, ord("U"): 1 << 24,
        ord("/"): 1 << 25,
        ord("@"): 1 << 26,
    }.get(idx, 0)
    for idx in range(128)
)

def _bits_for(chars: str) -> int:
    acc = 0
    for c in chars:
        acc |= _TRIGGER_BIT_BY_ORD[ord(c)]
    return acc

_PREFIX_TRIGGER_MASKS: tuple[int, ...] = (
    _bits_for("pk_live_"),
    _bits_for("pk_test_"),
    _bits_for("rk_live_"),
    _bits_for("rk_test_"),
    _bits_for("rs_live_"),
    _bits_for("rs_test_"),
    _bits_for("sk_live_"),
    _bits_for("sk_test_"),
    _bits_for("whsec_"),
    _bits_for("wgt_"),
)
_AUTH_BEARER_MASK = _bits_for("bearer")
_AUTH_BASIC_MASK = _bits_for("basic")
_AUTH_TOKEN_MASK = _bits_for("token")
_AUTH_HMAC_MASK = _bits_for("hmac-sha256")
_AUTH_DIGEST_MASK = _bits_for("digest")
_AUTH_OAUTH_MASK = _bits_for("oauth")
_URL_USERINFO_MASK = _bits_for(":/@")
_V1_BASE_MASK = _bits_for("v1")
_V1_EQ_BIT = _TRIGGER_BIT_BY_ORD[ord("=")]
_V1_COLON_BIT = _TRIGGER_BIT_BY_ORD[ord(":")]


class KeyRole(str, Enum):
    """Paymos Merchant API key role determined by prefix."""

    PAYMENT = "payment"
    PAYOUT = "payout"


class KeyEnvironment(str, Enum):
    """Paymos environment determined purely by key/secret prefix on ``https://api.paymos.io``."""

    LIVE = "live"
    SANDBOX = "sandbox"


@dataclass(frozen=True)
class KeyMetadata:
    """Validated metadata parsed from a Paymos Merchant API key."""

    role: KeyRole
    environment: KeyEnvironment
    masked_key: str


class _IdentitySeq:
    """Zero-allocation virtual index sequence for untransformed Pass-0 views."""

    __slots__ = ("_length", "_mode")

    def __init__(self, length: int, mode: int) -> None:
        self._length = length
        self._mode = mode  # 0: idx, 1: idx + 1, 2: 0

    def __len__(self) -> int:
        return self._length

    def __getitem__(self, idx: int) -> int:
        if idx < 0:
            idx += self._length
        if self._mode == 0:
            return idx
        if self._mode == 1:
            return idx + 1
        return 0

    def to_array(self) -> array:
        n = self._length
        if self._mode == 0:
            return array("i", range(n))
        if self._mode == 1:
            return array("i", range(1, n + 1))
        return array("i", [0]) * n


class _MappedView:
    """Escape/control-transformed view with exact original index spans and cumulative decode depth."""

    __slots__ = ("text", "orig_starts", "orig_ends", "bs_level", "decode_passes")

    def __init__(
        self,
        text: str,
        orig_starts: array | _IdentitySeq,
        orig_ends: array | _IdentitySeq,
        bs_level: array | _IdentitySeq,
        decode_passes: int = 0,
    ) -> None:
        self.text = text
        self.orig_starts = orig_starts
        self.orig_ends = orig_ends
        self.bs_level = bs_level
        self.decode_passes = decode_passes

    def ensure_arrays(self) -> tuple[array, array, array]:
        if isinstance(self.orig_starts, _IdentitySeq):
            starts = self.orig_starts.to_array()
            if (
                isinstance(self.orig_ends, _IdentitySeq)
                and self.orig_starts._mode == 0
                and self.orig_ends._mode == 1
            ):
                ends = starts[1:]
                ends.append(self.orig_starts._length)
            else:
                ends = self.orig_ends.to_array()  # type: ignore[union-attr]
            self.orig_starts = starts
            self.orig_ends = ends
            self.bs_level = self.bs_level.to_array()  # type: ignore[union-attr]
        return self.orig_starts, self.orig_ends, self.bs_level  # type: ignore[return-value]


class _LazyOrigSlice:
    """O(log K) virtual index view over a base array without copying per stripped view."""

    __slots__ = ("_base_arr", "_out_starts", "_base_starts")

    def __init__(self, base_arr: array, out_starts: list[int], base_starts: list[int]) -> None:
        self._base_arr = base_arr
        self._out_starts = out_starts
        self._base_starts = base_starts

    def __getitem__(self, idx: int) -> int:
        k = bisect_right(self._out_starts, idx) - 1
        return self._base_arr[self._base_starts[k] + (idx - self._out_starts[k])]


class _LazyStripView:
    """Zero-array-copy stripped view; materializes full ``_MappedView`` only on post-decode."""

    __slots__ = (
        "text",
        "orig_starts",
        "orig_ends",
        "bs_level",
        "decode_passes",
        "_base",
        "_kept_ranges",
    )

    def __init__(
        self,
        text: str,
        base: _MappedView,
        out_starts: list[int],
        base_starts: list[int],
        kept_ranges: list[tuple[int, int]],
    ) -> None:
        self.text = text
        self.orig_starts = _LazyOrigSlice(base.orig_starts, out_starts, base_starts)
        self.orig_ends = _LazyOrigSlice(base.orig_ends, out_starts, base_starts)
        self.bs_level = _LazyOrigSlice(base.bs_level, out_starts, base_starts)
        self.decode_passes = base.decode_passes
        self._base = base
        self._kept_ranges = kept_ranges

    def materialize(self) -> _MappedView:
        base = self._base
        in_starts, in_ends, in_levels = base.ensure_arrays()
        itemsize = in_starts.itemsize
        mv_starts = memoryview(in_starts).cast("B")
        mv_ends = memoryview(in_ends).cast("B")
        mv_levels = memoryview(in_levels).cast("B")
        out_starts = array("i")
        out_ends = array("i")
        out_levels = array("i")
        fb_s = out_starts.frombytes
        fb_e = out_ends.frombytes
        fb_l = out_levels.frombytes
        for a, b in self._kept_ranges:
            b0 = a * itemsize
            b1 = b * itemsize
            fb_s(mv_starts[b0:b1])
            fb_e(mv_ends[b0:b1])
            fb_l(mv_levels[b0:b1])
        return _MappedView(self.text, out_starts, out_ends, out_levels, self.decode_passes)


class _CtrlStringWatermark:
    """Strictly O(N) monotonic terminator watermark for OSC / ST control strings."""

    __slots__ = ("scan_start", "next_term", "term_end")

    def __init__(self) -> None:
        self.scan_start = -1
        self.next_term = -1
        self.term_end = -1


def _is_hex_code(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x46) or (0x61 <= code <= 0x66)


def _hex_value(ch: str) -> int:
    code = ord(ch)
    if 0x30 <= code <= 0x39:
        return code - 0x30
    if 0x41 <= code <= 0x46:
        return code - 0x41 + 10
    if 0x61 <= code <= 0x66:
        return code - 0x61 + 10
    return -1


def _is_ascii_upper(code: int) -> bool:
    return 0x41 <= code <= 0x5A


def _is_ascii_lower(code: int) -> bool:
    return 0x61 <= code <= 0x7A


def _is_ascii_digit(code: int) -> bool:
    return 0x30 <= code <= 0x39


def _is_ascii_alpha(code: int) -> bool:
    return (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_ascii_alnum(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_ident_code(code: int) -> bool:
    return _is_ascii_alnum(code) or code == 0x5F


def _is_printable_ascii_only(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x21 or code > 0x7E:
            return False
    return True


def _starts_with_ascii_ci(text: str, offset: int, target_lower: str) -> bool:
    t_len = len(target_lower)
    if offset < 0 or offset + t_len > len(text):
        return False
    return text[offset : offset + t_len].lower() == target_lower


def _is_disallowed_control_code(code: int) -> bool:
    return (
        code <= 0x1F
        or (0x7F <= code <= 0x9F)
        or code == 0x2028
        or code == 0x2029
    )


def _is_vt500_ignored_control_code(code: int) -> bool:
    """VT500/ECMA-48 ignored C0 controls (excluding CAN 0x18, SUB 0x1A, ESC 0x1B) and DEL 0x7F."""
    return code == 0x7F or (0x00 <= code <= 0x1F and code not in (0x18, 0x1A, 0x1B))


def _skip_vt500_controls(text: str, start_idx: int) -> int:
    n = len(text)
    p = start_idx
    _ord = ord
    while p < n and _is_vt500_ignored_control_code(_ord(text[p])):
        p += 1
    return p


def _cs_kind_7bit(code: int) -> int:
    if code == 0x5D:  # ']'
        return _CS_KIND_OSC
    if code == 0x50:  # 'P'
        return _CS_KIND_DCS
    if code == 0x58:  # 'X'
        return _CS_KIND_SOS
    if code == 0x5E:  # '^'
        return _CS_KIND_PM
    if code == 0x5F:  # '_'
        return _CS_KIND_APC
    return _CS_KIND_NONE


def _cs_kind_c1(code: int) -> int:
    if code == 0x9D:
        return _CS_KIND_OSC
    if code == 0x90:
        return _CS_KIND_DCS
    if code == 0x98:
        return _CS_KIND_SOS
    if code == 0x9E:
        return _CS_KIND_PM
    if code == 0x9F:
        return _CS_KIND_APC
    return _CS_KIND_NONE


def _is_two_byte_ecma48_esc(code: int) -> bool:
    if code < 0x30 or code > 0x7E:
        return False
    return code not in (0x5B, 0x5D, 0x50, 0x58, 0x5E, 0x5F)


def _popcount5(mask: int) -> int:
    c = 0
    while mask:
        c += mask & 1
        mask >>= 1
    return c


def contains_lone_surrogate(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains any lone UTF-16 surrogate code point."""
    if not isinstance(value, str):
        return False
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def contains_control_char(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains C0/DEL/C1 controls or U+2028/U+2029."""
    if not isinstance(value, str):
        return False
    for ch in value:
        if _is_disallowed_control_code(ord(ch)):
            return True
    return False


def contains_whitespace_or_control(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains any whitespace or disallowed control character."""
    if not isinstance(value, str):
        return False
    for ch in value:
        if ch.isspace() or _is_disallowed_control_code(ord(ch)):
            return True
    return False


def contains_anchored_secret_prefix(
    value: str | None,
    *,
    allow_widget_prefix: bool = False,
) -> bool:
    """Return ``True`` if ``value`` contains a separator-anchored Paymos credential prefix.

    Rejects anchored ``pk_``, ``rk_``, ``sk_``, ``rs_``, ``whsec_``, and (unless
    ``allow_widget_prefix=True``) ``wgt_`` prefixes while allowing benign identifiers
    such as ``task_live_1``, ``orders_live_1``, and ``inv_orders_live_1``.
    """
    if not isinstance(value, str) or len(value) < 3:
        return False
    prefixes = _SHORT_ANCHORED_PREFIXES_NO_WIDGET if allow_widget_prefix else _SHORT_ANCHORED_PREFIXES
    length = len(value)
    for i in range(length):
        if i > 0 and _is_ascii_alnum(ord(value[i - 1])):
            continue
        if value[i] not in _CREDENTIAL_FIRST_CHARS:
            continue
        for pref in prefixes:
            if _starts_with_ascii_ci(value, i, pref):
                return True
    return False


def contains_non_widget_secret_prefix(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains a separator-anchored secret prefix other than ``wgt_``."""
    return contains_anchored_secret_prefix(value, allow_widget_prefix=True)


# ---------------------------------------------------------------------------
# O(N) stack-based nested SGR/CSI collapsing & VT500/ECMA-48 ANSI scrubbing
# ---------------------------------------------------------------------------

_SGR_FRAME_ESC = 1
_SGR_FRAME_CSI = 2


def _collapse_nested_sgr_view(
    base: _MappedView,
    *,
    general_csi: bool = False,
    pop_esc2: bool = True,
) -> tuple[_MappedView | None, bool, bool]:
    """Collapse arbitrarily nested SGR/CSI frames in a single O(N) stack pass.

    Also pops embedded 2-byte ESC inside CSI (e.g. ``\\x1b[31\\x1bMm``, ``\\x1b[31\\x1b7m``)
    and re-fused 2-byte ESC finals (``\\x1b\\x1b[0mM``, ``\\x1b\\x00\\x1b[0m7``).
    Fails closed (returns ``(None, True, True)``) whenever nesting depth exceeds
    ``MAX_NESTED_SGR_DEPTH``.
    """
    s = base.text
    if "\x1b" not in s and "\x9b" not in s:
        return None, False, False
    n = len(s)
    in_starts = base.orig_starts
    in_ends = base.orig_ends
    in_levels = base.bs_level
    zero_levels = isinstance(in_levels, _IdentitySeq) and in_levels._mode == 2

    out_chars: list[str] = [""] * n
    out_starts = array("i", [0]) * n
    out_ends = array("i", [0]) * n
    out_levels: array | None = None if zero_levels else (array("i", [0]) * n)
    out_len = 0

    frame_out_start: list[int] = []
    frame_state: list[int] = []
    frame_digits: list[int] = []
    frame_had_inner: list[bool] = []
    frame_in_interm: list[bool] = []
    changed = False

    _ord = ord
    i = 0
    while i < n:
        ch = s[i]
        c = _ord(ch)
        if c == 0x1B:
            if len(frame_state) >= MAX_NESTED_SGR_DEPTH:
                return None, True, True
            frame_out_start.append(out_len)
            frame_state.append(_SGR_FRAME_ESC)
            frame_digits.append(0)
            frame_had_inner.append(False)
            frame_in_interm.append(False)
            out_chars[out_len] = ch
            out_starts[out_len] = in_starts[i]
            out_ends[out_len] = in_ends[i]
            if out_levels is not None:
                out_levels[out_len] = in_levels[i]
            out_len += 1
            i += 1
            continue

        if c == 0x9B:
            if len(frame_state) >= MAX_NESTED_SGR_DEPTH:
                return None, True, True
            frame_out_start.append(out_len)
            frame_state.append(_SGR_FRAME_CSI)
            frame_digits.append(0)
            frame_had_inner.append(False)
            frame_in_interm.append(False)
            out_chars[out_len] = ch
            out_starts[out_len] = in_starts[i]
            out_ends[out_len] = in_ends[i]
            if out_levels is not None:
                out_levels[out_len] = in_levels[i]
            out_len += 1
            i += 1
            continue

        if _is_vt500_ignored_control_code(c):
            if frame_had_inner:
                frame_had_inner[-1] = True
            out_chars[out_len] = ch
            out_starts[out_len] = in_starts[i]
            out_ends[out_len] = in_ends[i]
            if out_levels is not None:
                out_levels[out_len] = in_levels[i]
            out_len += 1
            i += 1
            continue

        top_idx = len(frame_state) - 1
        if top_idx >= 0:
            st = frame_state[top_idx]
            if st == _SGR_FRAME_ESC:
                if c == 0x5B and not s.startswith(REDACTED, i):  # '['
                    frame_state[top_idx] = _SGR_FRAME_CSI
                    frame_digits[top_idx] = 0
                    frame_in_interm[top_idx] = False
                    out_chars[out_len] = ch
                    out_starts[out_len] = in_starts[i]
                    out_ends[out_len] = in_ends[i]
                    if out_levels is not None:
                        out_levels[out_len] = in_levels[i]
                    out_len += 1
                    i += 1
                    continue
                if pop_esc2 and _is_two_byte_ecma48_esc(c) and (
                    top_idx > 0 or frame_had_inner[top_idx]
                ):
                    out_len = frame_out_start.pop()
                    frame_state.pop()
                    frame_digits.pop()
                    frame_had_inner.pop()
                    frame_in_interm.pop()
                    if frame_had_inner:
                        frame_had_inner[-1] = True
                    changed = True
                    i += 1
                    continue
                frame_out_start.clear()
                frame_state.clear()
                frame_digits.clear()
                frame_had_inner.clear()
                frame_in_interm.clear()
            else:  # _SGR_FRAME_CSI
                is_csi_final = (
                    (0x40 <= c <= 0x7E and not s.startswith(REDACTED, i))
                    if general_csi
                    else (c == 0x6D)  # 'm'
                )
                if is_csi_final:
                    out_len = frame_out_start.pop()
                    frame_state.pop()
                    frame_digits.pop()
                    frame_had_inner.pop()
                    frame_in_interm.pop()
                    if frame_had_inner:
                        frame_had_inner[-1] = True
                    changed = True
                    i += 1
                    continue
                if general_csi:
                    if not frame_in_interm[top_idx] and 0x30 <= c <= 0x3F:
                        out_chars[out_len] = ch
                        out_starts[out_len] = in_starts[i]
                        out_ends[out_len] = in_ends[i]
                        if out_levels is not None:
                            out_levels[out_len] = in_levels[i]
                        out_len += 1
                        i += 1
                        continue
                    if 0x20 <= c <= 0x2F:
                        frame_in_interm[top_idx] = True
                        out_chars[out_len] = ch
                        out_starts[out_len] = in_starts[i]
                        out_ends[out_len] = in_ends[i]
                        if out_levels is not None:
                            out_levels[out_len] = in_levels[i]
                        out_len += 1
                        i += 1
                        continue
                elif 0x30 <= c <= 0x39:
                    next_digits = frame_digits[top_idx] + 1
                    if next_digits <= 4:
                        frame_digits[top_idx] = next_digits
                        out_chars[out_len] = ch
                        out_starts[out_len] = in_starts[i]
                        out_ends[out_len] = in_ends[i]
                        if out_levels is not None:
                            out_levels[out_len] = in_levels[i]
                        out_len += 1
                        i += 1
                        continue
                elif c == 0x3B or c == 0x3A:  # ';' or ':'
                    frame_digits[top_idx] = 0
                    out_chars[out_len] = ch
                    out_starts[out_len] = in_starts[i]
                    out_ends[out_len] = in_ends[i]
                    if out_levels is not None:
                        out_levels[out_len] = in_levels[i]
                    out_len += 1
                    i += 1
                    continue
                frame_out_start.clear()
                frame_state.clear()
                frame_digits.clear()
                frame_had_inner.clear()
                frame_in_interm.clear()

        out_chars[out_len] = ch
        out_starts[out_len] = in_starts[i]
        out_ends[out_len] = in_ends[i]
        if out_levels is not None:
            out_levels[out_len] = in_levels[i]
        out_len += 1
        i += 1

    if not changed:
        return None, False, False

    final_text = "".join(out_chars[:out_len])
    final_starts = out_starts[:out_len]
    final_ends = out_ends[:out_len]
    final_levels: array | _IdentitySeq = (
        _IdentitySeq(out_len, 2) if out_levels is None else out_levels[:out_len]
    )
    return _MappedView(final_text, final_starts, final_ends, final_levels, base.decode_passes), True, False


def _scan_control_string_term(
    text: str,
    body_start: int,
    allow_bel: bool,
    wm: _CtrlStringWatermark,
    *,
    vt500_abort: bool = False,
) -> int:
    """Find exclusive end index of OSC/DCS/SOS/PM/APC terminator in O(N) amortized time.

    Honors unbounded ST bridges (``\\x1b <vt500-ignored>* \\``) and, when ``vt500_abort=True``,
    VT500 abort terminators (CAN 0x18 / SUB 0x1A consuming the byte; non-ST ESC or C1
    0x80..0x9F aborting before the new introducer). Operates on Unicode scalar values so
    multi-byte UTF-8 sequences are never misread as C1 controls.
    """
    if 0 <= wm.scan_start <= body_start <= wm.next_term:
        if wm.term_end >= 0:
            return wm.term_end
        if body_start < wm.next_term:
            return -1

    length = len(text)
    j = body_start
    c1_intro = _C1_CONTROL_STRING_INTRODUCERS
    _ord = ord
    found_next = length
    found_end = -1
    while j < length:
        code = _ord(text[j])
        if (allow_bel and code == 0x07) or code == 0x9C:
            found_next = j
            found_end = j + 1
            break
        if code == 0x18 or code == 0x1A:
            found_next = j
            found_end = (j + 1) if vt500_abort else -1
            break
        if code == 0x1B:
            after_esc = _skip_vt500_controls(text, j + 1)
            if after_esc < length and text[after_esc] == "\\":
                found_next = j
                found_end = after_esc + 1
                break
            found_next = j
            found_end = j if vt500_abort else -1
            break
        if (
            code == 0x9B
            or code in c1_intro
            or (vt500_abort and 0x80 <= code <= 0x9F)
        ):
            found_next = j
            found_end = j if vt500_abort else -1
            break
        if code == 0x0A or code == 0x0D:
            found_next = j
            found_end = -1
            break
        j += 1

    if found_next > wm.next_term or (found_next == wm.next_term and body_start < wm.scan_start):
        wm.scan_start = body_start
        wm.next_term = found_next
        wm.term_end = found_end
    return found_end


def _consume_csi_tail(
    text: str,
    start_idx: int,
    fallback: int,
    *,
    vt500_abort: bool = True,
) -> int:
    length = len(text)
    j = start_idx
    _ord = ord
    while j < length:
        c = _ord(text[j])
        if (0x30 <= c <= 0x3F) or _is_vt500_ignored_control_code(c):
            j += 1
        else:
            break
    while j < length:
        c = _ord(text[j])
        if (0x20 <= c <= 0x2F) or _is_vt500_ignored_control_code(c):
            j += 1
        else:
            break
    if j < length:
        if text.startswith(REDACTED, j):
            return j
        c = _ord(text[j])
        if 0x40 <= c <= 0x7E:
            return j + 1
        if vt500_abort:
            if c == 0x18 or c == 0x1A:
                return j + 1
            if c == 0x1B or (0x80 <= c <= 0x9F):
                return j
    return fallback


def _consume_nf_tail(
    text: str,
    start_idx: int,
    fallback: int,
    *,
    vt500_abort: bool = True,
) -> int:
    length = len(text)
    j = start_idx
    non_ign = 0
    _ord = ord
    while j < length:
        c = _ord(text[j])
        if _is_vt500_ignored_control_code(c):
            j += 1
        elif 0x20 <= c <= 0x2F and non_ign < _MAX_ESC_NF_INTERMEDIATES:
            non_ign += 1
            j += 1
        else:
            break
    if non_ign > 0 and j < length:
        if text.startswith(REDACTED, j):
            return j
        c = _ord(text[j])
        if 0x30 <= c <= 0x7E:
            return j + 1
        if vt500_abort:
            if c == 0x18 or c == 0x1A:
                return j + 1
            if c == 0x1B or (0x80 <= c <= 0x9F):
                return j
    return fallback


def _strip_vt500_abort_view(base: _MappedView) -> _MappedView | None:
    """Apply VT500-compliant aborting strip over ``base`` preserving exact original spans."""
    s = base.text
    n = len(s)
    if n == 0 or _ANY_CTRL_ONLY_RE.search(s) is None:
        return None
    in_starts = base.orig_starts
    in_ends = base.orig_ends
    in_levels = base.bs_level
    zero_levels = isinstance(in_levels, _IdentitySeq) and in_levels._mode == 2

    out_chars: list[str] = []
    out_starts = array("i")
    out_ends = array("i")
    out_levels: array | None = None if zero_levels else array("i")
    osc_wm = _CtrlStringWatermark()
    st_wm = _CtrlStringWatermark()
    _ord = ord
    changed = False
    i = 0
    while i < n:
        ch = s[i]
        code = _ord(ch)
        if code == 0x1B:
            changed = True
            p_idx = _skip_vt500_controls(s, i + 1)
            if p_idx >= n:
                i = p_idx
                continue
            nxt_code = _ord(s[p_idx])
            if nxt_code == 0x5B:  # '['
                if s.startswith(REDACTED, p_idx):
                    i = p_idx
                else:
                    i = _consume_csi_tail(s, p_idx + 1, p_idx, vt500_abort=True)
                continue
            cs_k = _cs_kind_7bit(nxt_code)
            if cs_k != _CS_KIND_NONE:
                allow_bel = cs_k == _CS_KIND_OSC
                wm = osc_wm if allow_bel else st_wm
                end_idx = _scan_control_string_term(s, p_idx + 1, allow_bel, wm, vt500_abort=True)
                i = end_idx if end_idx >= 0 else p_idx
                continue
            if 0x20 <= nxt_code <= 0x2F:
                i = _consume_nf_tail(s, p_idx, p_idx, vt500_abort=True)
                continue
            if _is_two_byte_ecma48_esc(nxt_code):
                i = p_idx + 1
                continue
            i += 1
            continue
        if code == 0x9B:
            changed = True
            i = _consume_csi_tail(s, i + 1, i + 1, vt500_abort=True)
            continue
        c1_k = _cs_kind_c1(code)
        if c1_k != _CS_KIND_NONE:
            changed = True
            allow_bel = c1_k == _CS_KIND_OSC
            wm = osc_wm if allow_bel else st_wm
            end_idx = _scan_control_string_term(s, i + 1, allow_bel, wm, vt500_abort=True)
            i = end_idx if end_idx >= 0 else i + 1
            continue
        if (
            (code <= 0x1F and code not in (0x09, 0x0A, 0x0D))
            or (0x7F <= code <= 0x9F)
            or code in (0x2028, 0x2029, 0xFFFD)
            or (0xD800 <= code <= 0xDFFF)
        ):
            changed = True
            i += 1
            continue
        out_chars.append(ch)
        out_starts.append(in_starts[i])
        out_ends.append(in_ends[i])
        if out_levels is not None:
            out_levels.append(in_levels[i])
        i += 1

    if not changed:
        return None
    final_levels: array | _IdentitySeq = (
        _IdentitySeq(len(out_chars), 2) if out_levels is None else out_levels
    )
    return _MappedView("".join(out_chars), out_starts, out_ends, final_levels, base.decode_passes)


def scrub_control_chars(text: str | None) -> str:
    """Strip 7-bit/8-bit ANSI CSI/OSC/DCS/SOS/PM/APC/nF/2-byte ESC, lone surrogates, and controls in O(N)."""
    if not isinstance(text, str) or not text:
        return ""
    search_skip = _SCRUB_SKIP_RE.search
    m_first = search_skip(text, 0)
    if m_first is None:
        return text
    if "\x1b" in text or "\x9b" in text:
        init_v = _MappedView(
            text,
            _IdentitySeq(len(text), 0),
            _IdentitySeq(len(text), 1),
            _IdentitySeq(len(text), 2),
            0,
        )
        collapsed_v, c_changed, c_exceeded = _collapse_nested_sgr_view(
            init_v, general_csi=False, pop_esc2=True
        )
        if c_exceeded:
            return REDACTED
        if c_changed and collapsed_v is not None:
            text = collapsed_v.text
        if "\x1b" in text or "\x9b" in text:
            init_v2 = _MappedView(
                text,
                _IdentitySeq(len(text), 0),
                _IdentitySeq(len(text), 1),
                _IdentitySeq(len(text), 2),
                0,
            )
            collapsed_csi, csi_changed, csi_exc = _collapse_nested_sgr_view(
                init_v2, general_csi=True, pop_esc2=True
            )
            if csi_exc:
                return REDACTED
            if csi_changed and collapsed_csi is not None:
                text = collapsed_csi.text
        m_first = search_skip(text, 0)
        if m_first is None:
            return text
    if (
        ("\x1b" in text or "\x9b" in text)
        and (
            _HAS_SCRUB_VT_REFUSION_RE.search(text) is not None
            or _HAS_NESTED_CSI_RE.search(text) is not None
        )
    ):
        orig_text = text
        orig_redacted_count = text.count(REDACTED)
        converged = False
        swallowed_redacted = False
        for _ in range(_MAX_VT_REFUSION_PASSES):
            nxt_text = _SCRUB_REFUSION_RE.sub("", text)
            if orig_redacted_count and nxt_text.count(REDACTED) < orig_redacted_count:
                swallowed_redacted = True
                break
            if nxt_text == text:
                converged = True
                break
            text = nxt_text
            if "\x1b" not in text and "\x9b" not in text:
                converged = True
                break
        if swallowed_redacted:
            text = orig_text
        elif not converged and (
            _HAS_SCRUB_VT_REFUSION_RE.search(text) is not None
            or _HAS_NESTED_CSI_RE.search(text) is not None
        ):
            return REDACTED
        m_first = search_skip(text, 0)
        if m_first is None:
            return text
    length = len(text)
    out: list[str] = []
    out_append = out.append
    osc_wm = _CtrlStringWatermark()
    st_wm = _CtrlStringWatermark()
    _ord = ord
    i = 0
    pos = m_first.start()
    while pos != -1:
        if pos > i:
            out_append(text[i:pos])
        i = pos
        ch = text[i]
        code = _ord(ch)
        if code == 0x1B:
            p_idx = _skip_vt500_controls(text, i + 1)
            if p_idx >= length:
                i = p_idx
            else:
                nxt = text[p_idx]
                nxt_code = _ord(nxt)
                if nxt == "[":
                    if text.startswith(REDACTED, p_idx):
                        i = p_idx
                    else:
                        i = _consume_csi_tail(text, p_idx + 1, p_idx, vt500_abort=True)
                else:
                    cs_k = _cs_kind_7bit(nxt_code)
                    if cs_k != _CS_KIND_NONE:
                        allow_bel = cs_k == _CS_KIND_OSC
                        wm = osc_wm if allow_bel else st_wm
                        end_idx = _scan_control_string_term(
                            text, p_idx + 1, allow_bel, wm, vt500_abort=True
                        )
                        i = end_idx if end_idx >= 0 else p_idx
                    elif 0x20 <= nxt_code <= 0x2F:
                        i = _consume_nf_tail(text, p_idx, p_idx, vt500_abort=True)
                    elif _is_two_byte_ecma48_esc(nxt_code):
                        i = p_idx + 1
                    else:
                        i += 1
        elif code == 0x9B:
            i = _consume_csi_tail(text, i + 1, i + 1, vt500_abort=True)
        else:
            c1_k = _cs_kind_c1(code)
            if c1_k != _CS_KIND_NONE:
                allow_bel = c1_k == _CS_KIND_OSC
                wm = osc_wm if allow_bel else st_wm
                end_idx = _scan_control_string_term(
                    text, i + 1, allow_bel, wm, vt500_abort=True
                )
                i = end_idx if end_idx >= 0 else i + 1
            elif code == 0x0D:
                out_append(" ")
                i += 2 if (i + 1 < length and text[i + 1] == "\n") else 1
            elif code == 0x0A or code == 0x09 or code == 0x2028 or code == 0x2029:
                out_append(" ")
                i += 1
            else:
                i += 1
        if i >= length:
            break
        m_next = search_skip(text, i)
        pos = m_next.start() if m_next is not None else -1
    if i < length:
        out_append(text[i:])
    return "".join(out)


# ---------------------------------------------------------------------------
# Key masking and Paymos credential classification/validation
# ---------------------------------------------------------------------------


def mask_key(key: str | None) -> str:
    """Return a log-safe masked representation of a Paymos key (e.g. ``pk_test_****``)."""
    if not isinstance(key, str) or not key.strip():
        return "(not configured)"
    if contains_control_char(key) or contains_lone_surrogate(key):
        return "(invalid)"
    scrubbed = scrub_control_chars(key).strip()
    if not scrubbed:
        return "(not configured)"
    for prefix in CREDENTIAL_PREFIXES:
        if _starts_with_ascii_ci(scrubbed, 0, prefix):
            return scrubbed[: len(prefix)] + "****"
    return "****"


def classify_api_key(api_key: str) -> KeyMetadata:
    """Validate and classify a Paymos Merchant API key using strict lowercase prefixes."""
    if not isinstance(api_key, str) or not api_key:
        raise ValueError("API key is required.")
    if len(api_key) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("API key exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(api_key)
        or contains_lone_surrogate(api_key)
        or not _is_printable_ascii_only(api_key)
        or ":" in api_key
    ):
        raise ValueError(
            "API key must contain printable ASCII characters without ':', whitespace, or controls."
        )
    if api_key.startswith("wgt_") or _starts_with_ascii_ci(api_key, 0, "wgt_"):
        raise ValueError(
            "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests."
        )
    match = _API_KEY_RE.fullmatch(api_key)
    if match is None:
        raise ValueError(
            "API key must use a strict lowercase prefix: 'pk_live_', 'pk_test_', 'rk_live_', or 'rk_test_'."
        )
    role_prefix, env_prefix = match.group(1), match.group(2)
    role = KeyRole.PAYMENT if role_prefix == "pk" else KeyRole.PAYOUT
    env = KeyEnvironment.LIVE if env_prefix == "live" else KeyEnvironment.SANDBOX
    return KeyMetadata(role=role, environment=env, masked_key=mask_key(api_key))


def validate_api_secret(api_secret: str) -> KeyEnvironment:
    """Validate a Paymos Merchant API signing secret (``sk_live_*`` or ``sk_test_*`` ONLY)."""
    if not isinstance(api_secret, str) or not api_secret:
        raise ValueError("API secret is required.")
    if len(api_secret) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("API secret exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(api_secret)
        or contains_lone_surrogate(api_secret)
        or not _is_printable_ascii_only(api_secret)
    ):
        raise ValueError(
            "API secret must contain printable non-whitespace ASCII characters without controls."
        )
    match = _API_SECRET_RE.fullmatch(api_secret)
    if match is None:
        raise ValueError(
            "API secret must use a strict lowercase prefix: 'sk_live_' or 'sk_test_'."
        )
    return KeyEnvironment.LIVE if match.group(1) == "live" else KeyEnvironment.SANDBOX


def validate_credential_pair(api_key: str, api_secret: str) -> KeyMetadata:
    """Validate that ``api_key`` (``pk_*``/``rk_*``) and ``api_secret`` (``sk_*``) match in environment."""
    meta = classify_api_key(api_key)
    secret_env = validate_api_secret(api_secret)
    if meta.environment != secret_env:
        raise ValueError(
            "API key and API secret environments must match (live with *_live_*, test with *_test_*)."
        )
    return meta


def validate_webhook_secret(secret: str) -> str:
    """Validate a Paymos webhook signing secret (``whsec_<printable-ascii>``)."""
    if not isinstance(secret, str) or not secret:
        raise ValueError("Webhook secret is required.")
    if len(secret) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("Webhook secret exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(secret)
        or contains_lone_surrogate(secret)
        or not _WEBHOOK_SECRET_RE.fullmatch(secret)
    ):
        raise ValueError(
            "Webhook secret must match whsec_<printable-ascii> without whitespace or controls."
        )
    lower = secret.lower()
    if lower in _BARE_WEBHOOK_SECRET_PREFIXES:
        raise ValueError("Webhook secret must include secret material after the prefix.")
    for bad in _DISALLOWED_WEBHOOK_SECRET_PREFIXES:
        if lower.startswith(bad):
            raise ValueError("Webhook secret must use the whsec_ prefix.")
    return secret


# ---------------------------------------------------------------------------
# Multi-pass O(N) escape decoder with exact spans & cumulative decode depth
# ---------------------------------------------------------------------------


def _is_valid_percent_at(s: str, i: int) -> bool:
    return (
        i + 2 < len(s)
        and s[i] == "%"
        and _is_hex_code(ord(s[i + 1]))
        and _is_hex_code(ord(s[i + 2]))
    )


def _is_n_hex_at(s: str, start: int, count: int) -> bool:
    if start + count > len(s):
        return False
    for k in range(start, start + count):
        if not _is_hex_code(ord(s[k])):
            return False
    return True


def _parse_braced_unicode(s: str, brace_idx: int) -> tuple[int, int] | None:
    """Parse ``{000...HEX}`` with unbounded leading zeros and <= 6 significant hex digits (<= 0x10FFFF)."""
    length = len(s)
    if brace_idx >= length or s[brace_idx] != "{":
        return None
    p = brace_idx + 1
    saw_zero = False
    while p < length and s[p] == "0":
        saw_zero = True
        p += 1
    sig_start = p
    sig_digits = 0
    while p < length and sig_digits < 6 and _is_hex_code(ord(s[p])):
        p += 1
        sig_digits += 1
    if (not saw_zero and sig_digits == 0) or p >= length or s[p] != "}":
        return None
    cp = 0 if sig_digits == 0 else int(s[sig_start:p], 16)
    if cp > 0x10FFFF:
        return None
    return p, cp


def _parse_8hex_unicode(s: str, start: int) -> int | None:
    if not _is_n_hex_at(s, start, 8):
        return None
    cp = int(s[start : start + 8], 16)
    if cp > 0x10FFFF:
        return None
    return cp


def _is_nonquote_escape_target_at(s: str, pos: int) -> bool:
    if pos >= len(s):
        return False
    ch = s[pos]
    return (
        ch == "/"
        or ch in _JSON_CONTROL_ESCAPES
        or (ch in ("x", "X") and _is_n_hex_at(s, pos + 1, 2))
        or (ch == "U" and _parse_8hex_unicode(s, pos + 1) is not None)
        or (
            ch in ("u", "U")
            and (_is_n_hex_at(s, pos + 1, 4) or _parse_braced_unicode(s, pos + 1) is not None)
        )
    )


def _has_decodable_escape(s: str) -> bool:
    if "%" not in s and "\\" not in s:
        return False
    m = _DECODABLE_ESCAPE_LEAD_RE.search(s)
    if m is None:
        return False
    length = len(s)
    pos = m.start()
    while pos < length:
        if s[pos] == "%":
            if _is_valid_percent_at(s, pos):
                return True
            next_search = pos + 1
        else:
            run_end = pos + 1
            while run_end < length and s[run_end] == "\\":
                run_end += 1
            if run_end < length:
                after = s[run_end]
                if after in ('"', "'"):
                    if (run_end - pos) & 1:
                        return True
                elif _is_nonquote_escape_target_at(s, run_end):
                    return True
            next_search = run_end
        m = _DECODABLE_ESCAPE_LEAD_RE.search(s, next_search)
        if m is None:
            return False
        pos = m.start()
    return False


def _decode_utf8_bytes_preserving_c1(raw_bytes: bytes) -> list[str]:
    """Decode RFC 3629 UTF-8 bytes while preserving standalone raw C1 sequence bytes (0x90..0x9F)."""
    out: list[str] = []
    n = len(raw_bytes)
    i = 0
    while i < n:
        b0 = raw_bytes[i]
        if b0 < 0x80:
            out.append(chr(b0))
            i += 1
            continue
        if 0xC2 <= b0 <= 0xDF and i + 1 < n:
            b1 = raw_bytes[i + 1]
            if (b1 & 0xC0) == 0x80:
                cp = ((b0 & 0x1F) << 6) | (b1 & 0x3F)
                out.append(chr(cp))
                i += 2
                continue
        elif 0xE0 <= b0 <= 0xEF and i + 2 < n:
            b1 = raw_bytes[i + 1]
            b2 = raw_bytes[i + 2]
            if (b1 & 0xC0) == 0x80 and (b2 & 0xC0) == 0x80:
                cp = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F)
                if cp >= 0x0800 and not (0xD800 <= cp <= 0xDFFF):
                    out.append(chr(cp))
                    i += 3
                    continue
        elif 0xF0 <= b0 <= 0xF4 and i + 3 < n:
            b1 = raw_bytes[i + 1]
            b2 = raw_bytes[i + 2]
            b3 = raw_bytes[i + 3]
            if (b1 & 0xC0) == 0x80 and (b2 & 0xC0) == 0x80 and (b3 & 0xC0) == 0x80:
                cp = (
                    ((b0 & 0x07) << 18)
                    | ((b1 & 0x3F) << 12)
                    | ((b2 & 0x3F) << 6)
                    | (b3 & 0x3F)
                )
                if 0x10000 <= cp <= 0x10FFFF:
                    out.append(chr(cp))
                    i += 4
                    continue
        if b0 in _RAW_C1_SEQUENCE_BYTES:
            out.append(chr(b0))
        else:
            out.append(_REPLACEMENT_CHAR)
        i += 1
    return out


def _decode_one_mapped_pass_with_bounds(view: _MappedView) -> tuple[_MappedView, bool, int]:
    """Decode one pass and also return the exact unchanged suffix length ``len(s) - last_edit_end``."""
    s = view.text
    in_starts, in_ends, in_levels = view.ensure_arrays()
    pass_num = view.decode_passes + 1
    length = len(s)

    out_chunks: list[str] = []
    out_starts = array("i")
    out_ends = array("i")
    out_levels = array("i")
    itemsize = in_starts.itemsize
    mv_starts = memoryview(in_starts).cast("B")
    mv_ends = memoryview(in_ends).cast("B")
    mv_levels = memoryview(in_levels).cast("B")
    changed = False
    last_edit_end = 0
    search_lead = _DECODABLE_ESCAPE_LEAD_RE.search
    i = 0

    while i < length:
        m_lead = search_lead(s, i)
        if m_lead is None:
            if i == 0:
                return view, False, length
            out_chunks.append(s[i:])
            b0 = i * itemsize
            out_starts.frombytes(mv_starts[b0:])
            out_ends.frombytes(mv_ends[b0:])
            out_levels.frombytes(mv_levels[b0:])
            break
        nxt_special = m_lead.start()

        if nxt_special > i:
            out_chunks.append(s[i:nxt_special])
            b0 = i * itemsize
            b1 = nxt_special * itemsize
            out_starts.frombytes(mv_starts[b0:b1])
            out_ends.frombytes(mv_ends[b0:b1])
            out_levels.frombytes(mv_levels[b0:b1])
            i = nxt_special

        ch = s[i]

        # 1. Contiguous backslash runs before quotes (k=1, 3, 5, 7, ...) or non-quote targets
        if ch == "\\":
            run_end = i + 1
            while run_end < length and s[run_end] == "\\":
                run_end += 1
            k = run_end - i
            after = s[run_end] if run_end < length else ""
            if after in ('"', "'"):
                if (k & 1) == 0:
                    out_chunks.append(s[i:run_end])
                    b0 = i * itemsize
                    b1 = run_end * itemsize
                    out_starts.frombytes(mv_starts[b0:b1])
                    out_ends.frombytes(mv_ends[b0:b1])
                    out_levels.frombytes(mv_levels[b0:b1])
                    i = run_end
                    continue
                if (k % 4) == 1:
                    lit_pairs = (k - 1) // 2
                    for m in range(lit_pairs):
                        p0 = i + (m * 2)
                        out_chunks.append("\\")
                        out_starts.append(in_starts[p0])
                        out_ends.append(in_ends[p0 + 1])
                        out_levels.append(0)
                    out_chunks.append(after)
                    out_starts.append(in_starts[run_end - 1])
                    out_ends.append(in_ends[run_end])
                    out_levels.append(pass_num)
                    changed = True
                    i = run_end + 1
                    last_edit_end = i
                    continue
                new_count = (k - 1) // 2
                for m in range(new_count):
                    p0 = i + (m * 2)
                    en = in_ends[run_end - 1] if m == new_count - 1 else in_ends[p0 + 1]
                    out_chunks.append("\\")
                    out_starts.append(in_starts[p0])
                    out_ends.append(en)
                    out_levels.append(0)
                changed = True
                i = run_end
                last_edit_end = i
                continue

            if k >= 2:
                if _is_nonquote_escape_target_at(s, run_end):
                    lit_pairs = k // 2
                    pair_end = i + (lit_pairs * 2)
                    out_chunks.append("\\" * lit_pairs)
                    out_starts.extend(in_starts[i:pair_end:2])
                    out_ends.extend(in_ends[i + 1 : pair_end : 2])
                    out_levels.frombytes(b"\x00" * (lit_pairs * itemsize))
                    changed = True
                    i = run_end - (k & 1)
                    last_edit_end = i
                    continue
                out_chunks.append(s[i:run_end])
                b0 = i * itemsize
                b1 = run_end * itemsize
                out_starts.frombytes(mv_starts[b0:b1])
                out_ends.frombytes(mv_ends[b0:b1])
                out_levels.frombytes(mv_levels[b0:b1])
                i = run_end
                continue

            # Single backslash escapes
            if i + 1 < length:
                nxt = s[i + 1]
                # 2. Braced Unicode escape \u{000...HEX}
                if nxt in ("u", "U"):
                    braced = _parse_braced_unicode(s, i + 2)
                    if braced is not None:
                        close_brace, cp = braced
                        emitted = (
                            _REPLACEMENT_CHAR
                            if (cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF)
                            else chr(cp)
                        )
                        out_chunks.append(emitted)
                        out_starts.append(in_starts[i])
                        out_ends.append(in_ends[close_brace])
                        out_levels.append(0)
                        changed = True
                        i = close_brace + 1
                        last_edit_end = i
                        continue
                    # 3a. 8-hex Unicode escape \UXXXXXXXX (before 4-hex \uXXXX)
                    if nxt == "U":
                        cp8 = _parse_8hex_unicode(s, i + 2)
                        if cp8 is not None:
                            emitted = (
                                _REPLACEMENT_CHAR if (0xD800 <= cp8 <= 0xDFFF) else chr(cp8)
                            )
                            out_chunks.append(emitted)
                            out_starts.append(in_starts[i])
                            out_ends.append(in_ends[i + 9])
                            out_levels.append(0)
                            changed = True
                            i += 10
                            last_edit_end = i
                            continue
                    # 3b. 4-hex Unicode escape \uXXXX (with surrogate pair combining)
                    if _is_n_hex_at(s, i + 2, 4):
                        cu = int(s[i + 2 : i + 6], 16)
                        if (
                            0xD800 <= cu <= 0xDBFF
                            and i + 11 < length
                            and s[i + 6] == "\\"
                            and s[i + 7] in ("u", "U")
                            and _is_n_hex_at(s, i + 8, 4)
                        ):
                            lo = int(s[i + 8 : i + 12], 16)
                            if 0xDC00 <= lo <= 0xDFFF:
                                combined = 0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00)
                                out_chunks.append(chr(combined))
                                out_starts.append(in_starts[i])
                                out_ends.append(in_ends[i + 11])
                                out_levels.append(0)
                                changed = True
                                i += 12
                                last_edit_end = i
                                continue
                        emitted = _REPLACEMENT_CHAR if (0xD800 <= cu <= 0xDFFF) else chr(cu)
                        out_chunks.append(emitted)
                        out_starts.append(in_starts[i])
                        out_ends.append(in_ends[i + 5])
                        out_levels.append(0)
                        changed = True
                        i += 6
                        last_edit_end = i
                        continue
                # 4. 2-hex escape \xXX
                if nxt in ("x", "X") and _is_n_hex_at(s, i + 2, 2):
                    cp = int(s[i + 2 : i + 4], 16)
                    out_chunks.append(chr(cp))
                    out_starts.append(in_starts[i])
                    out_ends.append(in_ends[i + 3])
                    out_levels.append(0)
                    changed = True
                    i += 4
                    last_edit_end = i
                    continue
                # 5. JSON escaped slash \/ and single-char control escapes
                if nxt == "/":
                    out_chunks.append("/")
                    out_starts.append(in_starts[i])
                    out_ends.append(in_ends[i + 1])
                    out_levels.append(0)
                    changed = True
                    i += 2
                    last_edit_end = i
                    continue
                ctrl_mapped = _JSON_CONTROL_ESCAPES.get(nxt)
                if ctrl_mapped is not None:
                    out_chunks.append(ctrl_mapped)
                    out_starts.append(in_starts[i])
                    out_ends.append(in_ends[i + 1])
                    out_levels.append(0)
                    changed = True
                    i += 2
                    last_edit_end = i
                    continue

        # 6. Percent-encoding %XX (single ASCII byte or contiguous UTF-8 / raw C1 run)
        if ch == "%" and _is_valid_percent_at(s, i):
            byte_val = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
            if byte_val < 0x80:
                out_chunks.append(chr(byte_val))
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[i + 2])
                out_levels.append(0)
                changed = True
                i += 3
                last_edit_end = i
                continue
            run_start = i
            raw_bytes = bytearray()
            while i < length and _is_valid_percent_at(s, i):
                b = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
                if b < 0x80:
                    break
                raw_bytes.append(b)
                i += 3
            decoded_chars = _decode_utf8_bytes_preserving_c1(bytes(raw_bytes))
            span_s = in_starts[run_start]
            span_e = in_ends[i - 1]
            for dec_ch in decoded_chars:
                out_chunks.append(dec_ch)
                out_starts.append(span_s)
                out_ends.append(span_e)
                out_levels.append(0)
            changed = True
            last_edit_end = i
            continue

        out_chunks.append(ch)
        out_starts.append(in_starts[i])
        out_ends.append(in_ends[i])
        out_levels.append(in_levels[i])
        i += 1

    if not changed:
        return view, False, length
    return (
        _MappedView("".join(out_chunks), out_starts, out_ends, out_levels, pass_num),
        True,
        length - last_edit_end,
    )


def _decode_one_mapped_pass(view: _MappedView) -> tuple[_MappedView, bool]:
    nxt, changed, _ = _decode_one_mapped_pass_with_bounds(view)
    return nxt, changed


# ---------------------------------------------------------------------------
# Pre-parsed O(N) control event builder, 5-bit selective unwrap, & view graph
# ---------------------------------------------------------------------------


def _could_strip_form_escape(s: str) -> bool:
    """Exact sound C-speed check: can stripping controls from ``s`` create a NEW decodable escape?"""
    if "%" not in s and "\\" not in s:
        return False
    return _POTENTIAL_STRIP_ESC_RE.search(s) is not None


def _has_strip_bridged_escape(view: _MappedView) -> bool:
    """Return ``True`` if control-stripping bridged a NEW decodable ``%XX`` or ``\\...`` across a gap."""
    s = view.text
    if "%" not in s and "\\" not in s:
        return False
    os_ = view.orig_starts
    oe_ = view.orig_ends
    n = len(s)

    pos = s.find("%")
    while pos != -1:
        if _is_valid_percent_at(s, pos):
            if os_[pos + 1] != oe_[pos] or os_[pos + 2] != oe_[pos + 1]:
                return True
        pos = s.find("%", pos + 1)

    pos = s.find("\\")
    while pos != -1:
        bs_end = pos
        while bs_end < n and s[bs_end] == "\\":
            bs_end += 1
        k = bs_end - pos
        if bs_end < n:
            nxt = s[bs_end]
            esc_end = -1
            if nxt in ('"', "'") and (k & 1) == 1:
                esc_end = bs_end + 1
            elif nxt == "/" or nxt in _JSON_CONTROL_ESCAPES:
                esc_end = bs_end + 1
            elif nxt in ("x", "X") and _is_n_hex_at(s, bs_end + 1, 2):
                esc_end = bs_end + 3
            elif nxt == "U" and _parse_8hex_unicode(s, bs_end + 1) is not None:
                esc_end = bs_end + 9
            elif nxt in ("u", "U"):
                if _is_n_hex_at(s, bs_end + 1, 4):
                    esc_end = bs_end + 5
                else:
                    braced = _parse_braced_unicode(s, bs_end + 1)
                    if braced is not None:
                        esc_end = braced[0] + 1
            if esc_end > pos:
                for t in range(pos + 1, esc_end):
                    if os_[t] != oe_[t - 1]:
                        return True
        pos = s.find("\\", bs_end)
    return False


def _view_control_flags(
    s: str,
) -> tuple[bool, bool, bool, bool, bool, bool, bool, bool, bool, int]:
    """Scan control properties in C-speed O(N) checks.

    Returns ``(has_ansi, has_non_ansi_ctrl, has_esc, has_c1, has_2byte_ident,
    has_2byte_alpha, has_esc2_78, has_esc2_other_digit, has_swallowable_final, cs_mask)``.
    """
    has_esc = "\x1b" in s
    has_c1 = _HAS_C1_CTRL_RE.search(s) is not None
    has_ansi = has_esc or has_c1
    has_non_ansi_ctrl = _HAS_NON_ANSI_CTRL_RE.search(s) is not None

    cs_mask = _CS_KIND_NONE
    if has_ansi:
        if (has_esc and "\x1b]" in s) or (has_c1 and "\x9d" in s):
            cs_mask |= _CS_KIND_OSC
        if (has_esc and "\x1bP" in s) or (has_c1 and "\x90" in s):
            cs_mask |= _CS_KIND_DCS
        if (has_esc and "\x1bX" in s) or (has_c1 and "\x98" in s):
            cs_mask |= _CS_KIND_SOS
        if (has_esc and "\x1b^" in s) or (has_c1 and "\x9e" in s):
            cs_mask |= _CS_KIND_PM
        if (has_esc and "\x1b_" in s) or (has_c1 and "\x9f" in s):
            cs_mask |= _CS_KIND_APC

    has_esc2_78 = has_esc and ("\x1b7" in s or "\x1b8" in s)
    has_esc2_other_digit = has_esc and (_HAS_ESC2_OTHER_DIGIT_RE.search(s) is not None)
    has_2byte_alpha = has_esc and (_HAS_ESC2_ALPHA_RE.search(s) is not None)
    has_2byte_ident = has_esc2_78 or has_esc2_other_digit or has_2byte_alpha
    has_swallowable_final = has_ansi and (_HAS_SWALLOWABLE_FINAL_RE.search(s) is not None)

    return (
        has_ansi,
        has_non_ansi_ctrl,
        has_esc,
        has_c1,
        has_2byte_ident,
        has_2byte_alpha,
        has_esc2_78,
        has_esc2_other_digit,
        has_swallowable_final,
        cs_mask,
    )


@lru_cache(maxsize=None)
def _get_strip_regex(
    strip_all_controls: bool,
    cs_mode: int,
    unwrap_kind: int,
    strip_intro_2byte: bool,
    mode_2byte: int,
    preserve_mode: int,
    has_c1: bool = True,
) -> re.Pattern[str]:
    """Build strictly O(N), zero-backtracking C-speed strip regex for a control-strip mode."""
    parts: list[str] = []
    csi_intro = r"(?:\x1b\[(?!REDACTED\])|\x9b)" if has_c1 else r"\x1b\[(?!REDACTED\])"

    # 1. CSI (7-bit \x1b[ and optional 8-bit \x9b), guarding [REDACTED] and optional final preservation
    if preserve_mode == _PRESERVE_ALL_IDENT:
        parts.append(
            csi_intro
            + r"(?:[\x30-\x3f]*[\x20-\x2f]+|(?:[\x30-\x39]*[\x3a-\x3f])+)?"
            + r"(?=[A-GIL-Za-ln-z_])"
        )
    parts.append(
        csi_intro + r"[\x30-\x3f]*[\x20-\x2f]*(?:(?=\[REDACTED\])|[\x40-\x7e])"
    )

    # 2. Five ECMA-48 control-string families (OSC, DCS, SOS, PM, APC)
    strip_osc = cs_mode == _CS_STRIP_ALL or (
        cs_mode == _CS_STRIP_SELECTIVE and unwrap_kind != _CS_KIND_OSC
    )
    if strip_osc:
        osc_intro = r"(?:\x1b\]|\x9d)" if has_c1 else r"\x1b\]"
        parts.append(osc_intro + r"[^\x07\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x07|\x1b\\|\x9c)")
    elif strip_intro_2byte:
        parts.append(r"\x1b\]|\x9d" if has_c1 else r"\x1b\]")
    elif has_c1:
        parts.append(r"\x9d")

    non_osc_spec = (
        (_CS_KIND_DCS, "P", r"\x90"),
        (_CS_KIND_SOS, "X", r"\x98"),
        (_CS_KIND_PM, r"\^", r"\x9e"),
        (_CS_KIND_APC, "_", r"\x9f"),
    )
    strip_7: list[str] = []
    strip_8: list[str] = []
    unwrap_7: list[str] = []
    unwrap_8: list[str] = []
    for k_flag, c7, c8 in non_osc_spec:
        if cs_mode == _CS_STRIP_ALL or (cs_mode == _CS_STRIP_SELECTIVE and unwrap_kind != k_flag):
            strip_7.append(c7)
            if has_c1:
                strip_8.append(c8)
        else:
            if strip_intro_2byte:
                unwrap_7.append(c7)
            if has_c1:
                unwrap_8.append(c8)

    if strip_7:
        st_intro = (
            rf"(?:\x1b[{''.join(strip_7)}]|[{''.join(strip_8)}])"
            if strip_8
            else rf"\x1b[{''.join(strip_7)}]"
        )
        parts.append(st_intro + r"[^\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x1b\\|\x9c)")
    if unwrap_7:
        parts.append(rf"\x1b[{''.join(unwrap_7)}]")
    if unwrap_8:
        parts.append(rf"[{''.join(unwrap_8)}]")

    # 3. nF ESC (\x1b + intermediates 0x20..0x2F + final 0x30..0x7E)
    if preserve_mode != _PRESERVE_NONE:
        parts.append(r"\x1b[\x20-\x2f]{1,16}(?:(?=[0-9A-Za-z_]|\[REDACTED\])|[\x30-\x7e])")
    else:
        parts.append(r"\x1b[\x20-\x2f]{1,16}(?:(?=\[REDACTED\])|[\x30-\x7e])")

    # 4. 2-byte ECMA-48 ESC (strictly excluding CSI/CS introducers [, ], P, X, ^, _)
    if mode_2byte == _ESC2_NON_IDENT:
        parts.append(r"\x1b[:;<=>?@\\`{|}~]")
    elif mode_2byte == _ESC2_VT100:
        parts.append(r"\x1b[78:;<=>?@\\`{|}~]")
    elif mode_2byte == _ESC2_NON_ALPHA:
        parts.append(r"\x1b[0-9:;<=>?@\\`{|}~]")
    else:
        parts.append(r"\x1b[0-9:;<=>?@A-OQ-WYZa-z\\`{|}~]")

    # 5. Trailing lone controls
    if strip_all_controls:
        parts.append(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]")
    else:
        parts.append(r"[\x1b\x90\x98\x9b\x9d\x9e\x9f]" if has_c1 else r"\x1b")

    return re.compile("|".join(parts))


def _strip_lazy_by_regex(base: _MappedView, rx: re.Pattern[str]) -> _LazyStripView | None:
    """Build a zero-array-copy ``_LazyStripView`` from ``rx.finditer(base.text)``."""
    s = base.text
    n = len(s)
    chunks: list[str] = []
    out_starts: list[int] = []
    base_starts: list[int] = []
    kept_ranges: list[tuple[int, int]] = []
    app_chunk = chunks.append
    app_out = out_starts.append
    app_base = base_starts.append
    app_range = kept_ranges.append
    out_len = 0
    cursor = 0
    changed = False
    for m in rx.finditer(s):
        st = m.start()
        en = m.end()
        if en <= st:
            continue
        changed = True
        if st > cursor:
            app_chunk(s[cursor:st])
            app_out(out_len)
            app_base(cursor)
            app_range((cursor, st))
            out_len += st - cursor
        cursor = en
    if not changed:
        return None
    if cursor < n:
        app_chunk(s[cursor:n])
        app_out(out_len)
        app_base(cursor)
        app_range((cursor, n))
    text_out = "".join(chunks)
    if not text_out:
        return None
    return _LazyStripView(text_out, base, out_starts, base_starts, kept_ranges)


@lru_cache(maxsize=None)
def _get_stage1_cs_regex(
    cs_mode: int,
    unwrap_kind: int,
    strip_intro_2byte: bool,
    preserve_mode: int,
    has_c1: bool = True,
) -> re.Pattern[str]:
    """Stage-1 regex: strips CSI, control strings, nF ESC, and bare non-2byte-ESC intros, leaving 2-byte ESC intact."""
    parts: list[str] = []
    csi_intro = r"(?:\x1b\[(?!REDACTED\])|\x9b)" if has_c1 else r"\x1b\[(?!REDACTED\])"

    if preserve_mode == _PRESERVE_ALL_IDENT:
        parts.append(
            csi_intro
            + r"(?:[\x30-\x3f]*[\x20-\x2f]+|(?:[\x30-\x39]*[\x3a-\x3f])+)?"
            + r"(?=[A-GIL-Za-ln-z_])"
        )
    parts.append(
        csi_intro + r"[\x30-\x3f]*[\x20-\x2f]*(?:(?=\[REDACTED\])|[\x40-\x7e])"
    )

    strip_osc = cs_mode == _CS_STRIP_ALL or (
        cs_mode == _CS_STRIP_SELECTIVE and unwrap_kind != _CS_KIND_OSC
    )
    if strip_osc:
        osc_intro = r"(?:\x1b\]|\x9d)" if has_c1 else r"\x1b\]"
        parts.append(osc_intro + r"[^\x07\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x07|\x1b\\|\x9c)")
    elif strip_intro_2byte:
        parts.append(r"\x1b\]|\x9d" if has_c1 else r"\x1b\]")
    elif has_c1:
        parts.append(r"\x9d")

    non_osc_spec = (
        (_CS_KIND_DCS, "P", r"\x90"),
        (_CS_KIND_SOS, "X", r"\x98"),
        (_CS_KIND_PM, r"\^", r"\x9e"),
        (_CS_KIND_APC, "_", r"\x9f"),
    )
    strip_7: list[str] = []
    strip_8: list[str] = []
    unwrap_7: list[str] = []
    unwrap_8: list[str] = []
    for k_flag, c7, c8 in non_osc_spec:
        if cs_mode == _CS_STRIP_ALL or (cs_mode == _CS_STRIP_SELECTIVE and unwrap_kind != k_flag):
            strip_7.append(c7)
            if has_c1:
                strip_8.append(c8)
        else:
            if strip_intro_2byte:
                unwrap_7.append(c7)
            if has_c1:
                unwrap_8.append(c8)

    if strip_7:
        st_intro = (
            rf"(?:\x1b[{''.join(strip_7)}]|[{''.join(strip_8)}])"
            if strip_8
            else rf"\x1b[{''.join(strip_7)}]"
        )
        parts.append(st_intro + r"[^\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x1b\\|\x9c)")
    if unwrap_7:
        parts.append(rf"\x1b[{''.join(unwrap_7)}]")
    if unwrap_8:
        parts.append(rf"[{''.join(unwrap_8)}]")

    if preserve_mode != _PRESERVE_NONE:
        parts.append(r"\x1b[\x20-\x2f]{1,16}(?:(?=[0-9A-Za-z_]|\[REDACTED\])|[\x30-\x7e])")
    else:
        parts.append(r"\x1b[\x20-\x2f]{1,16}(?:(?=\[REDACTED\])|[\x30-\x7e])")

    # Strip any bare ESC NOT followed by a valid 2-byte ECMA-48 ESC char so Stage 1 NEVER
    # fuses a preceding bare ESC with a subsequent character in Stage 2.
    parts.append(r"\x1b(?![0-9:;<=>?@A-OQ-WYZa-z\\`{|}~])")
    if has_c1:
        parts.append(r"[\x90\x98\x9b\x9d\x9e\x9f]")
    return re.compile("|".join(parts))


def _strip_token_lead_view(
    base: _MappedView,
    *,
    cs_mode: int,
    strip_intro_2byte: bool,
    mode_2byte: int,
    explicit_matcher: _AhoCorasickMatcher | None,
    check_builtin: bool,
) -> _LazyStripView | None:
    """Strictly O(N) TokenLead strip preserving CSI/nF-ESC ident finals only when a full prefix or explicit secret starts there."""
    s = base.text
    n = len(s)
    if n == 0:
        return None
    _ord = ord
    esc2_mask = _ESC2_MASKS[mode_2byte]
    main_wm_osc = _CtrlStringWatermark()
    main_wm_st = _CtrlStringWatermark()
    look_wm_osc = _CtrlStringWatermark()
    look_wm_st = _CtrlStringWatermark()
    skip_cache: dict[int, int] = {}
    ws_cache: dict[int, int] = {}
    lead_memo: dict[tuple[str, int], bool] = {}
    match_non_ansi_run = _NON_ANSI_CTRL_RUN_RE.match
    explicit_next = (
        explicit_matcher._next
        if explicit_matcher is not None and len(explicit_matcher._next) > 1
        else None
    )
    explicit_end = explicit_matcher._exact_end if explicit_next is not None else None

    def _single_stripped_step(pos: int) -> int:
        code = _ord(s[pos])
        if (0x20 <= code <= 0x7E) or code in (0x09, 0x0A, 0x0D):
            return pos
        if not (
            code <= 0x1F
            or (0x7F <= code <= 0x9F)
            or code == 0x2028
            or code == 0x2029
            or code == 0xFFFD
            or (0xD800 <= code <= 0xDFFF)
        ):
            return pos
        if code == 0x1B:
            if pos + 1 >= n:
                return pos + 1
            c1_code = _ord(s[pos + 1])
            if c1_code == 0x5B:
                if s.startswith(REDACTED, pos + 1):
                    return pos + 1
                j = pos + 2
                while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                    j += 1
                if j < n and s.startswith(REDACTED, j):
                    return j
                if j < n and 0x40 <= _ord(s[j]) <= 0x7E:
                    return j + 1
                return pos + 1
            if c1_code in (0x5D, 0x50, 0x58, 0x5E, 0x5F):
                if cs_mode == _CS_STRIP_ALL:
                    t_end = _scan_control_string_term(
                        s,
                        pos + 2,
                        c1_code == 0x5D,
                        look_wm_osc if c1_code == 0x5D else look_wm_st,
                    )
                    if t_end > 0:
                        return t_end
                    return pos + 1
                return pos + 2 if strip_intro_2byte else pos + 1
            if 0x20 <= c1_code <= 0x2F:
                j = pos + 1
                lim = pos + 1 + _MAX_ESC_NF_INTERMEDIATES
                if lim > n:
                    lim = n
                while j < lim and 0x20 <= _ord(s[j]) <= 0x2F:
                    j += 1
                if j < n and s.startswith(REDACTED, j):
                    return j
                if j < n and 0x30 <= _ord(s[j]) <= 0x7E:
                    return j + 1
                return pos + 1
            if 0x30 <= c1_code <= 0x7E:
                if not _is_ident_code(c1_code):
                    return pos + 2
                if c1_code == 0x37 or c1_code == 0x38:
                    return pos + 2 if (esc2_mask & 0b0010) else pos + 1
                if 0x30 <= c1_code <= 0x39:
                    return pos + 2 if (esc2_mask & 0b0100) else pos + 1
                return pos + 2 if (esc2_mask & 0b1000) else pos + 1
            return pos + 1
        if code == 0x9B:
            j = pos + 1
            while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                j += 1
            if j < n and s.startswith(REDACTED, j):
                return j
            if j < n and 0x40 <= _ord(s[j]) <= 0x7E:
                return j + 1
            return pos + 1
        if code in _C1_CONTROL_STRING_INTRODUCERS:
            if cs_mode == _CS_STRIP_ALL:
                t_end = _scan_control_string_term(
                    s,
                    pos + 1,
                    code == 0x9D,
                    look_wm_osc if code == 0x9D else look_wm_st,
                )
                if t_end > 0:
                    return t_end
            return pos + 1
        m_run = match_non_ansi_run(s, pos)
        return m_run.end() if m_run is not None else pos + 1

    def _skip_stripped_run(p: int) -> int:
        cached = skip_cache.get(p)
        if cached is not None:
            return cached
        cur = p
        visited: list[int] = []
        while cur < n:
            c_hit = skip_cache.get(cur)
            if c_hit is not None:
                cur = c_hit
                break
            nxt = _single_stripped_step(cur)
            if nxt <= cur:
                break
            visited.append(cur)
            cur = nxt
        for v in visited:
            skip_cache[v] = cur
        return cur

    def _skip_ws_and_stripped(p: int) -> int:
        cached = ws_cache.get(p)
        if cached is not None:
            return cached
        cur = p
        visited: list[int] = []
        while cur < n:
            c_hit = ws_cache.get(cur)
            if c_hit is not None:
                cur = c_hit
                break
            cur2 = _skip_stripped_run(cur)
            if cur2 < n and s[cur2] in _V1_WHITESPACE:
                visited.append(cur)
                cur = cur2 + 1
                continue
            cur = cur2
            break
        for v in visited:
            ws_cache[v] = cur
        return cur

    def _matches_token_lead(lead_pos: int) -> bool:
        ch0 = s[lead_pos]
        c0_lo = ch0.lower() if check_builtin else ""
        has_builtin = check_builtin and c0_lo in _TOKEN_LEAD_FIRST_CHARS
        exp_state0 = explicit_next[0].get(ch0) if explicit_next is not None else None
        if not has_builtin and exp_state0 is None:
            return False
        if exp_state0 is not None and explicit_end is not None and explicit_end[exp_state0]:
            return True
        first_after = _skip_stripped_run(lead_pos + 1)
        mkey = (ch0, first_after)
        cached_res = lead_memo.get(mkey)
        if cached_res is not None:
            return cached_res

        res = False
        if has_builtin:
            cred_cands = _CRED_PREFIXES_BY_FIRST.get(c0_lo)
            if cred_cands is not None:
                vis = [c0_lo]
                cur = first_after
                max_len = 6 if c0_lo == "w" else 8
                while len(vis) < max_len:
                    if cur >= n:
                        break
                    vis.append(s[cur].lower())
                    cur = _skip_stripped_run(cur + 1)
                    vlen = len(vis)
                    v_last = vis[-1]
                    any_alive = False
                    for cand in cred_cands:
                        if vlen <= len(cand) and cand[vlen - 1] == v_last:
                            matched = True
                            for k in range(vlen - 1):
                                if cand[k] != vis[k]:
                                    matched = False
                                    break
                            if matched:
                                if vlen == len(cand):
                                    res = True
                                    break
                                any_alive = True
                    if res or not any_alive:
                        break
            elif c0_lo in _AUTH_PREFIXES_BY_FIRST:
                auth_cands = _AUTH_PREFIXES_BY_FIRST[c0_lo]
                vis = [c0_lo]
                cur = first_after
                max_len = 11 if c0_lo == "h" else 6
                while len(vis) < max_len:
                    if cur >= n:
                        break
                    vis.append(s[cur].lower())
                    cur = _skip_stripped_run(cur + 1)
                    vlen = len(vis)
                    v_last = vis[-1]
                    any_alive = False
                    for cand in auth_cands:
                        if vlen <= len(cand) and cand[vlen - 1] == v_last:
                            matched = True
                            for k in range(vlen - 1):
                                if cand[k] != vis[k]:
                                    matched = False
                                    break
                            if matched:
                                if vlen == len(cand):
                                    if cur < n and (
                                        s[cur] in _AUTH_SEPARATORS or s[cur] == ":"
                                    ):
                                        res = True
                                        break
                                else:
                                    any_alive = True
                    if res or not any_alive:
                        break
            else:
                p = first_after
                if p < n and s[p] == "1":
                    p = _skip_stripped_run(p + 1)
                    if p < n and s[p] in ('"', "'"):
                        p = _skip_stripped_run(p + 1)
                    p = _skip_ws_and_stripped(p)
                    if p < n and s[p] in ("=", ":"):
                        res = True
        if not res and exp_state0 is not None and explicit_next is not None and explicit_end is not None:
            state = exp_state0
            cur = first_after
            depth = 1
            while depth < 64:
                if cur >= n:
                    break
                nxt_state = explicit_next[state].get(s[cur])
                if nxt_state is None:
                    break
                state = nxt_state
                depth += 1
                cur = _skip_stripped_run(cur + 1)
                if explicit_end[state]:
                    res = True
                    break
            else:
                res = True
        lead_memo[mkey] = res
        return res

    chunks: list[str] = []
    out_starts: list[int] = []
    base_starts: list[int] = []
    kept_ranges: list[tuple[int, int]] = []
    app_chunk = chunks.append
    app_out = out_starts.append
    app_base = base_starts.append
    app_range = kept_ranges.append
    out_len = 0
    cursor = 0
    changed = False
    search_ctrl = _ANY_CTRL_ONLY_RE.search
    i = 0

    while i < n:
        m = search_ctrl(s, i)
        if m is None:
            break
        pos = m.start()
        code = _ord(s[pos])
        strip_end = pos + 1

        if code == 0x1B:
            if pos + 1 < n:
                c1_code = _ord(s[pos + 1])
                if c1_code == 0x5B:
                    if not s.startswith(REDACTED, pos + 1):
                        csi_start = pos + 2
                        j = csi_start
                        while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                            j += 1
                        while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                            j += 1
                        if j < n and s.startswith(REDACTED, j):
                            strip_end = j
                        elif j < n and 0x40 <= _ord(s[j]) <= 0x7E:
                            if (
                                (j == csi_start or not s[j - 1].isdigit())
                                and _is_ident_code(_ord(s[j]))
                                and _matches_token_lead(j)
                            ):
                                strip_end = j
                            else:
                                strip_end = j + 1
                elif c1_code in (0x5D, 0x50, 0x58, 0x5E, 0x5F):
                    if cs_mode == _CS_STRIP_ALL:
                        t_end = _scan_control_string_term(
                            s,
                            pos + 2,
                            c1_code == 0x5D,
                            main_wm_osc if c1_code == 0x5D else main_wm_st,
                        )
                        if t_end > 0:
                            strip_end = t_end
                    elif strip_intro_2byte:
                        strip_end = pos + 2
                elif 0x20 <= c1_code <= 0x2F:
                    j = pos + 1
                    lim = pos + 1 + _MAX_ESC_NF_INTERMEDIATES
                    if lim > n:
                        lim = n
                    while j < lim and 0x20 <= _ord(s[j]) <= 0x2F:
                        j += 1
                    if j < n and s.startswith(REDACTED, j):
                        strip_end = j
                    elif j < n and 0x30 <= _ord(s[j]) <= 0x7E:
                        if _is_ident_code(_ord(s[j])) and _matches_token_lead(j):
                            strip_end = j
                        else:
                            strip_end = j + 1
                elif 0x30 <= c1_code <= 0x7E:
                    if not _is_ident_code(c1_code):
                        strip_end = pos + 2
                    elif c1_code == 0x37 or c1_code == 0x38:
                        if esc2_mask & 0b0010:
                            strip_end = pos + 2
                    elif 0x30 <= c1_code <= 0x39:
                        if esc2_mask & 0b0100:
                            strip_end = pos + 2
                    elif esc2_mask & 0b1000:
                        strip_end = pos + 2
        elif code == 0x9B:
            csi_start = pos + 1
            j = csi_start
            while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                j += 1
            if j < n and s.startswith(REDACTED, j):
                strip_end = j
            elif j < n and 0x40 <= _ord(s[j]) <= 0x7E:
                if (
                    (j == csi_start or not s[j - 1].isdigit())
                    and _is_ident_code(_ord(s[j]))
                    and _matches_token_lead(j)
                ):
                    strip_end = j
                else:
                    strip_end = j + 1
        elif code in _C1_CONTROL_STRING_INTRODUCERS:
            if cs_mode == _CS_STRIP_ALL:
                t_end = _scan_control_string_term(
                    s,
                    pos + 1,
                    code == 0x9D,
                    main_wm_osc if code == 0x9D else main_wm_st,
                )
                if t_end > 0:
                    strip_end = t_end
        else:
            m_run = match_non_ansi_run(s, pos)
            if m_run is not None:
                strip_end = m_run.end()

        changed = True
        if pos > cursor:
            app_chunk(s[cursor:pos])
            app_out(out_len)
            app_base(cursor)
            app_range((cursor, pos))
            out_len += pos - cursor
        cursor = strip_end
        i = strip_end

    if not changed:
        return None
    if cursor < n:
        app_chunk(s[cursor:n])
        app_out(out_len)
        app_base(cursor)
        app_range((cursor, n))
    text_out = "".join(chunks)
    if not text_out:
        return None
    return _LazyStripView(text_out, base, out_starts, base_starts, kept_ranges)


_SELECTIVE_KIND_NONE = 0
_SELECTIVE_KIND_CRED = 1
_SELECTIVE_KIND_AUTH = 2
_SELECTIVE_KIND_V1 = 3
_MAX_SELECTIVE_EXPLICIT_STATES = 256
# Pure formatting / erase / cursor-home CSI finals ('m', 'K', 'J', 'H') skipped inside bodies
# so masked keys (pk_test_\x1b[K****) and colored text (\x1b[31m...\x1b[0m) stay zero-FP.
_PURE_SKIP_CSI_FINALS: frozenset[int] = frozenset({0x6D, 0x4B, 0x4A, 0x48})
_SELECTIVE_TRIGGER_CORE_RE = re.compile(
    r"\x1b(?:\[(?![0-9;]+m)|[\x20-\x2f]|[A-OQ-WYZa-z])|\x9b(?![0-9;]+m)"
)
_SELECTIVE_TRIGGER_WITH_DIGIT_RE = re.compile(
    r"\x1b(?:\[(?![0-9;]+m)|[\x20-\x2f]|[0-9A-OQ-WYZa-z])|\x9b(?![0-9;]+m)"
)
_SELECTIVE_TRIGGER_WITH_SGR_RE = re.compile(
    r"\x1b(?:\[|[\x20-\x2f]|[A-OQ-WYZa-z])|\x9b"
)
_SELECTIVE_TRIGGER_FULL_RE = re.compile(
    r"\x1b(?:\[|[\x20-\x2f]|[0-9A-OQ-WYZa-z])|\x9b"
)
_SELECTIVE_TRIGGER_CS_UNWRAP_RE = re.compile(
    r"\x1b(?:\[|[\x20-\x2f]|[0-9A-Za-z_])|\x9b"
)
_FAST_CRED_RUN_RE = re.compile(r"[^\x00-\x20\x7f-\uffff\"'`<>,;()\[\]{}\\&%]+")
_FAST_BASIC_RUN_RE = re.compile(r"[0-9A-Za-z+/:\-_]+", re.ASCII)
_FAST_BASIC_ALL_RE = re.compile(r"[0-9A-Za-z+/=:\-_]+", re.ASCII)
_SELECTIVE_DIGIT_ESC_RUN_RE = re.compile(r"(?:\x1b[0-9])+")
_SELECTIVE_CS_OSC_RE = re.compile(
    r"(?:(?:\x1b\]|\x9d)[^\x07\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x07|\x1b\\|\x9c))+"
)
_SELECTIVE_CS_DCS_RE = re.compile(
    r"(?:(?:\x1bP|\x90)[^\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x1b\\|\x9c))+"
)
_SELECTIVE_CS_SOS_RE = re.compile(
    r"(?:(?:\x1bX|\x98)[^\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x1b\\|\x9c))+"
)
_SELECTIVE_CS_PM_RE = re.compile(
    r"(?:(?:\x1b\^|\x9e)[^\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x1b\\|\x9c))+"
)
_SELECTIVE_CS_APC_RE = re.compile(
    r"(?:(?:\x1b_|\x9f)[^\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x1b\\|\x9c))+"
)


def _build_selective_builtin_trie() -> tuple[list[dict[str, int]], list[int], list[str]]:
    next_tbl: list[dict[str, int]] = [{}]
    kind_tbl: list[int] = [_SELECTIVE_KIND_NONE]
    name_tbl: list[str] = [""]

    def _add(word: str, kind: int, tag: str) -> None:
        st = 0
        for ch in word:
            nxt = next_tbl[st].get(ch)
            if nxt is None:
                nxt = len(next_tbl)
                next_tbl[st][ch] = nxt
                next_tbl.append({})
                kind_tbl.append(_SELECTIVE_KIND_NONE)
                name_tbl.append("")
            st = nxt
        kind_tbl[st] = kind
        name_tbl[st] = tag

    for pref in CREDENTIAL_PREFIXES:
        _add(pref, _SELECTIVE_KIND_CRED, pref)
    _add("bearer", _SELECTIVE_KIND_AUTH, "bearer")
    _add("basic", _SELECTIVE_KIND_AUTH, "basic")
    _add("token", _SELECTIVE_KIND_AUTH, "token")
    _add("hmac-sha256", _SELECTIVE_KIND_AUTH, "hmac")
    _add("v1", _SELECTIVE_KIND_V1, "v1")
    return next_tbl, kind_tbl, name_tbl


_HAS_NF_ESC_RE = re.compile(r"\x1b[\x20-\x2f]")
_SELECTIVE_CS_ALL_RE = re.compile(
    r"(?:(?:\x1b\]|\x9d)[^\x07\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x07|\x1b\\|\x9c)"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x1b\\|\x9c)"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x8f\x91-\x97\x99\x9a\x9c\u2028\u2029\ufffd\ud800-\udfff])+"
)
_SELECTIVE_TRIE_NEXT, _SELECTIVE_TRIE_KIND, _SELECTIVE_TRIE_NAME = _build_selective_builtin_trie()
_SELECTIVE_ROOT_NEXT = _SELECTIVE_TRIE_NEXT[0]
_SELECTIVE_BUILTIN_CHARS = frozenset(
    ch for trans in _SELECTIVE_TRIE_NEXT for ch in trans
)


def _scan_selective_ansi_nfa(
    raw_view: _MappedView,
    view: _MappedView,
    *,
    cs_unwrap_mask: int,
    explicit_matcher: _AhoCorasickMatcher | None,
    check_builtin: bool,
    out_spans: list[tuple[int, int]],
    stop_after: int = -1,
) -> bool:
    """Strictly O(N) streaming NFA matching tokens across arbitrary mixed CSI/nF/Esc2 sequences.

    Each intervening ANSI escape sequence may either be stripped completely (pure formatting
    such as ``\\x1b[K``, ``\\x1b[m``, ``\\x1b[J``, ``\\x1b[H``, ``\\x1bM``) or contribute its
    swallowed ident character (such as ``\\x1b[s``, ``\\x1b[1s``, ``\\x1b s``, ``\\x1b(s``,
    ``\\x1bs``, ``\\x9bs``, ``\\x1b2``). ``cs_unwrap_mask`` is a 5-bit mask specifying which
    ECMA-48 control-string kinds (OSC/DCS/SOS/PM/APC) to unwrap vs strip. Returns ``True``
    only if the explicit NFA state cap or linear tail-step cap is exceeded.
    """
    s = view.text
    n = len(s)
    if n == 0:
        return False

    os_ = view.orig_starts
    oe_ = view.orig_ends
    lvl = view.bs_level
    _ord = ord
    match_cs_all = _SELECTIVE_CS_ALL_RE.match
    match_cs_osc = _SELECTIVE_CS_OSC_RE.match
    match_cs_dcs = _SELECTIVE_CS_DCS_RE.match
    match_cs_sos = _SELECTIVE_CS_SOS_RE.match
    match_cs_pm = _SELECTIVE_CS_PM_RE.match
    match_cs_apc = _SELECTIVE_CS_APC_RE.match
    match_non_ansi_run = _NON_ANSI_CTRL_RUN_RE.match
    match_digit_esc_run = _SELECTIVE_DIGIT_ESC_RUN_RE.match
    match_fast_cred = _FAST_CRED_RUN_RE.match
    match_fast_basic = _FAST_BASIC_RUN_RE.match
    search_trig_core = _SELECTIVE_TRIGGER_CORE_RE.search
    search_trig_dig = _SELECTIVE_TRIGGER_WITH_DIGIT_RE.search
    search_trig_sgr = _SELECTIVE_TRIGGER_WITH_SGR_RE.search
    search_trig_full = _SELECTIVE_TRIGGER_FULL_RE.search
    search_trig_cs_unwrap = _SELECTIVE_TRIGGER_CS_UNWRAP_RE.search
    has_ident_cs_unwrap = bool(cs_unwrap_mask & (_CS_KIND_DCS | _CS_KIND_SOS | _CS_KIND_APC))

    exp_next = (
        explicit_matcher._next
        if explicit_matcher is not None and len(explicit_matcher._next) > 1
        else None
    )
    exp_end = explicit_matcher._exact_end if exp_next is not None else None
    exp_root = exp_next[0] if exp_next is not None else None
    lookback = max(64, (explicit_matcher.max_pattern_len + 4) if explicit_matcher is not None else 64)

    # Sound earliest positions where 2-byte digit ESC (\x1b0..\x1b9) or digit-param SGR 'm' (\x1b[31m)
    # can ever contribute to a built-in (v1 / HMAC-SHA256) or explicit secret match.
    first_digit_starter = n
    first_sgr_m_starter = n
    if check_builtin:
        for ch_cand in ("v", "V", "h", "H"):
            fpos = s.find(ch_cand)
            if fpos != -1 and fpos < first_digit_starter:
                first_digit_starter = fpos
        for ch_cand in ("h", "H"):
            fpos = s.find(ch_cand)
            if fpos != -1 and fpos < first_sgr_m_starter:
                first_sgr_m_starter = fpos
    if exp_root is not None and explicit_matcher is not None:
        if explicit_matcher._has_digit:
            for rk in exp_root:
                if "0" <= rk <= "9":
                    first_digit_starter = 0
                    break
                fpos = s.find(rk)
                if fpos != -1 and fpos < first_digit_starter:
                    first_digit_starter = fpos
        if explicit_matcher._has_lower_m:
            for rk in exp_root:
                if rk == "m":
                    first_sgr_m_starter = 0
                    break
                fpos = s.find(rk)
                if fpos != -1 and fpos < first_sgr_m_starter:
                    first_sgr_m_starter = fpos

    ctrl_parse_cache: dict[int, tuple[int, str | None, int, bool]] = {}
    ctrl_skip_cache: dict[int, int] = {}
    pure_ctrl_skip_cache: dict[int, int] = {}
    auth_sep_cache: dict[int, int] = {}
    auth_bws_cache: dict[int, int] = {}
    auth_ext_cache: dict[int, int] = {}
    v1_ws_cache: dict[int, int] = {}
    v1_nonhex_ctrl_cache: dict[int, int] = {}
    swallowed_starts: set[int] = set()
    has_eq_in_s = "=" in s

    cred_emitted_start = -1
    cred_emitted_end = -1
    cred_fail_xform_end = -1
    cred_fail_raw_end = -1
    auth_emitted_start = -1
    auth_emitted_end = -1
    basic_invalid_pct_end = -1
    auth_dot_only_end = -1
    auth_tail_seen: set[tuple[str, int, bool]] = set()
    v1_emitted_end = -1
    v1_fail_unquoted_end = -1
    v1_tail_seen: set[tuple[int, bool, str]] = set()

    nfa_tail_steps = 0
    max_nfa_tail_steps = max(16384, 32 * n)
    nfa_budget_exceeded = False

    raw_qt: _QuoteTracker | None = None
    view_qt: _QuoteTracker | None = None
    raw_idx = 0
    raw_len = len(raw_view.text)
    raw_os = raw_view.orig_starts

    def _is_ctrl_at(idx: int) -> bool:
        code = _ord(s[idx])
        if (0x20 <= code <= 0x7E) or code in (0x09, 0x0A, 0x0D):
            return False
        return (
            code <= 0x1F
            or (0x7F <= code <= 0x9F)
            or code == 0x2028
            or code == 0x2029
            or code == 0xFFFD
            or (0xD800 <= code <= 0xDFFF)
        )

    def _parse_ctrl(pos: int) -> tuple[int, str | None, int, bool]:
        """Return ``(full_end, swallowed_ident_char_or_none, hex_csi_len, is_body_swallow)``."""
        cached_p = ctrl_parse_cache.get(pos)
        if cached_p is not None:
            return cached_p
        res = _parse_ctrl_uncached(pos)
        ctrl_parse_cache[pos] = res
        return res

    def _parse_ctrl_uncached(pos: int) -> tuple[int, str | None, int, bool]:
        code = _ord(s[pos])
        if code == 0x1B:
            if pos + 1 >= n:
                return pos + 1, None, 0, False
            c1 = _ord(s[pos + 1])
            if c1 == 0x5B:  # CSI \x1b[
                if s.startswith(REDACTED, pos + 1):
                    return pos + 1, None, 0, False
                csi_start = pos + 2
                j = csi_start
                while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                    j += 1
                param_end = j
                while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                    j += 1
                if j < n and s.startswith(REDACTED, j):
                    return j, None, 0, False
                if j < n and 0x40 <= _ord(s[j]) <= 0x7E:
                    f_ch = s[j]
                    f_code = _ord(f_ch)
                    swallowed = f_ch if _is_ident_code(f_code) else None
                    is_body = swallowed is not None and f_code not in _PURE_SKIP_CSI_FINALS
                    hex_len = 0
                    if (0x41 <= f_code <= 0x46) or (0x61 <= f_code <= 0x66):
                        if param_end == j:
                            if param_end == csi_start:
                                hex_len = 1
                            else:
                                all_hex = True
                                for k in range(csi_start, param_end):
                                    if not _is_hex_code(_ord(s[k])):
                                        all_hex = False
                                        break
                                if all_hex:
                                    hex_len = (j - csi_start) + 1
                                elif not (0x30 <= _ord(s[j - 1]) <= 0x39):
                                    hex_len = 1
                        elif not (0x30 <= _ord(s[j - 1]) <= 0x39):
                            hex_len = 1
                    return j + 1, swallowed, hex_len, is_body
                # Unterminated CSI (e.g. \x1b[1 followed by \x1b): strip \x1b[ introducer only
                return csi_start, None, 0, False
            if c1 == 0x5D:  # OSC \x1b]
                if cs_unwrap_mask & _CS_KIND_OSC:
                    return pos + 2, None, 0, False
                m_cs = match_cs_all(s, pos) if cs_unwrap_mask == 0 else match_cs_osc(s, pos)
                if m_cs is not None:
                    return m_cs.end(), None, 0, False
                return pos + 1, None, 0, False
            if c1 in (0x50, 0x58, 0x5E, 0x5F):  # DCS/SOS/PM/APC
                if c1 == 0x50:
                    k_bit = _CS_KIND_DCS
                    m_fn = match_cs_dcs
                elif c1 == 0x58:
                    k_bit = _CS_KIND_SOS
                    m_fn = match_cs_sos
                elif c1 == 0x5E:
                    k_bit = _CS_KIND_PM
                    m_fn = match_cs_pm
                else:
                    k_bit = _CS_KIND_APC
                    m_fn = match_cs_apc
                if cs_unwrap_mask & k_bit:
                    sw = s[pos + 1] if _is_ident_code(c1) else None
                    return pos + 2, sw, 0, (sw is not None)
                m_cs = match_cs_all(s, pos) if cs_unwrap_mask == 0 else m_fn(s, pos)
                if m_cs is not None:
                    return m_cs.end(), None, 0, False
                return pos + 1, None, 0, False
            if 0x20 <= c1 <= 0x2F:  # nF ESC
                j = pos + 1
                lim = min(n, pos + 1 + _MAX_ESC_NF_INTERMEDIATES)
                while j < lim and 0x20 <= _ord(s[j]) <= 0x2F:
                    j += 1
                if j < n and s.startswith(REDACTED, j):
                    return j, None, 0, False
                if j < n and 0x30 <= _ord(s[j]) <= 0x7E:
                    f_ch = s[j]
                    f_code = _ord(f_ch)
                    sw = f_ch if _is_ident_code(f_code) else None
                    return j + 1, sw, (1 if _is_hex_code(f_code) else 0), (sw is not None)
                return pos + 1, None, 0, False
            if 0x30 <= c1 <= 0x7E:  # 2-byte ECMA-48 ESC
                ch2 = s[pos + 1]
                sw = ch2 if _is_ident_code(c1) else None
                return pos + 2, sw, (1 if _is_hex_code(c1) else 0), (sw is not None)
            return pos + 1, None, 0, False
        if code == 0x9B:  # 8-bit C1 CSI
            csi_start = pos + 1
            j = csi_start
            while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                j += 1
            param_end = j
            while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                j += 1
            if j < n and s.startswith(REDACTED, j):
                return j, None, 0, False
            if j < n and 0x40 <= _ord(s[j]) <= 0x7E:
                f_ch = s[j]
                f_code = _ord(f_ch)
                swallowed = f_ch if _is_ident_code(f_code) else None
                is_body = swallowed is not None and f_code not in _PURE_SKIP_CSI_FINALS
                hex_len = 0
                if (0x41 <= f_code <= 0x46) or (0x61 <= f_code <= 0x66):
                    if param_end == j:
                        if param_end == csi_start:
                            hex_len = 1
                        else:
                            all_hex = True
                            for k in range(csi_start, param_end):
                                if not _is_hex_code(_ord(s[k])):
                                    all_hex = False
                                    break
                            if all_hex:
                                hex_len = (j - csi_start) + 1
                            elif not (0x30 <= _ord(s[j - 1]) <= 0x39):
                                hex_len = 1
                    elif not (0x30 <= _ord(s[j - 1]) <= 0x39):
                        hex_len = 1
                return j + 1, swallowed, hex_len, is_body
            return csi_start, None, 0, False
        if code == 0x9D:  # 8-bit C1 OSC
            if cs_unwrap_mask & _CS_KIND_OSC:
                return pos + 1, None, 0, False
            m_cs = match_cs_all(s, pos) if cs_unwrap_mask == 0 else match_cs_osc(s, pos)
            if m_cs is not None:
                return m_cs.end(), None, 0, False
            return pos + 1, None, 0, False
        if code in (0x90, 0x98, 0x9E, 0x9F):  # 8-bit C1 DCS/SOS/PM/APC
            if code == 0x90:
                k_bit = _CS_KIND_DCS
                m_fn = match_cs_dcs
            elif code == 0x98:
                k_bit = _CS_KIND_SOS
                m_fn = match_cs_sos
            elif code == 0x9E:
                k_bit = _CS_KIND_PM
                m_fn = match_cs_pm
            else:
                k_bit = _CS_KIND_APC
                m_fn = match_cs_apc
            if cs_unwrap_mask & k_bit:
                return pos + 1, None, 0, False
            m_cs = match_cs_all(s, pos) if cs_unwrap_mask == 0 else m_fn(s, pos)
            if m_cs is not None:
                return m_cs.end(), None, 0, False
            return pos + 1, None, 0, False
        m_run = match_non_ansi_run(s, pos)
        return (m_run.end() if m_run is not None else pos + 1), None, 0, False

    def _skip_ctrls(p: int) -> int:
        cached = ctrl_skip_cache.get(p)
        if cached is not None:
            return cached
        start_p = p
        visited: list[int] | None = None
        while p < n and _is_ctrl_at(p):
            cached_inner = ctrl_skip_cache.get(p)
            if cached_inner is not None:
                p = cached_inner
                break
            nxt, _, _, _ = _parse_ctrl(p)
            if nxt <= p:
                break
            if p != start_p:
                if visited is None:
                    visited = [p]
                else:
                    visited.append(p)
            p = nxt
        if p > start_p:
            ctrl_skip_cache[start_p] = p
            if visited is not None:
                for vp in visited:
                    ctrl_skip_cache[vp] = p
        return p

    def _skip_pure_ctrls(p: int) -> int:
        cached = pure_ctrl_skip_cache.get(p)
        if cached is not None:
            return cached
        start_p = p
        visited: list[int] | None = None
        while p < n and _is_ctrl_at(p):
            cached_inner = pure_ctrl_skip_cache.get(p)
            if cached_inner is not None:
                p = cached_inner
                break
            nxt, _, _, is_body_sw = _parse_ctrl(p)
            if is_body_sw or nxt <= p:
                break
            if p != start_p:
                if visited is None:
                    visited = [p]
                else:
                    visited.append(p)
            p = nxt
        if p > start_p:
            pure_ctrl_skip_cache[start_p] = p
            if visited is not None:
                for vp in visited:
                    pure_ctrl_skip_cache[vp] = p
        return p

    def _skip_auth_seps(p: int) -> int:
        cached = auth_sep_cache.get(p)
        if cached is not None:
            return cached
        start_p = p
        visited: list[int] | None = None
        while p < n:
            p = _skip_pure_ctrls(p)
            cached_inner = auth_sep_cache.get(p)
            if cached_inner is not None:
                p = cached_inner
                break
            if p < n and (s[p] in _AUTH_SEPARATORS or s[p] == ":"):
                if p != start_p:
                    if visited is None:
                        visited = [p]
                    else:
                        visited.append(p)
                p += 1
            else:
                break
        if p > start_p:
            auth_sep_cache[start_p] = p
            if visited is not None:
                for vp in visited:
                    auth_sep_cache[vp] = p
        return p

    def _skip_auth_bws(p: int) -> int:
        cached = auth_bws_cache.get(p)
        if cached is not None:
            return cached
        start_p = p
        visited: list[int] | None = None
        while p < n:
            p = _skip_pure_ctrls(p)
            cached_inner = auth_bws_cache.get(p)
            if cached_inner is not None:
                p = cached_inner
                break
            if p < n and s[p] in (" ", "\t"):
                if p != start_p:
                    if visited is None:
                        visited = [p]
                    else:
                        visited.append(p)
                p += 1
            else:
                break
        if p > start_p:
            auth_bws_cache[start_p] = p
            if visited is not None:
                for vp in visited:
                    auth_bws_cache[vp] = p
        return p

    def _skip_v1_ws(p: int) -> int:
        cached = v1_ws_cache.get(p)
        if cached is not None:
            return cached
        start_p = p
        visited: list[int] | None = None
        while p < n:
            p = _skip_ctrls(p)
            cached_inner = v1_ws_cache.get(p)
            if cached_inner is not None:
                p = cached_inner
                break
            if p < n and s[p] in _V1_WHITESPACE:
                if p != start_p:
                    if visited is None:
                        visited = [p]
                    else:
                        visited.append(p)
                p += 1
            else:
                break
        if p > start_p:
            v1_ws_cache[start_p] = p
            if visited is not None:
                for vp in visited:
                    v1_ws_cache[vp] = p
        return p

    def _skip_non_hex_ctrls(p: int) -> int:
        cached = v1_nonhex_ctrl_cache.get(p)
        if cached is not None:
            return cached
        start_p = p
        visited: list[int] | None = None
        while p < n and _is_ctrl_at(p):
            cached_inner = v1_nonhex_ctrl_cache.get(p)
            if cached_inner is not None:
                p = cached_inner
                break
            nxt, _, hlen, _ = _parse_ctrl(p)
            if hlen > 0 or nxt <= p:
                break
            if p != start_p:
                if visited is None:
                    visited = [p]
                else:
                    visited.append(p)
            p = nxt
        if p > start_p:
            v1_nonhex_ctrl_cache[start_p] = p
            if visited is not None:
                for vp in visited:
                    v1_nonhex_ctrl_cache[vp] = p
        return p

    def _emit_cred_tail(start_pos: int, after_pos: int, prefix_len: int) -> None:
        nonlocal cred_emitted_start, cred_emitted_end, cred_fail_xform_end, cred_fail_raw_end
        nonlocal nfa_tail_steps, nfa_budget_exceeded
        if nfa_budget_exceeded:
            return
        if after_pos < cred_emitted_end:
            if start_pos < cred_emitted_start:
                cred_emitted_start = start_pos
                out_spans.append((os_[start_pos], oe_[cred_emitted_end - 1]))
            return
        prefix_transformed = (
            view.decode_passes > 0
            or (start_pos in swallowed_starts)
            or (after_pos > start_pos and (oe_[after_pos - 1] - os_[start_pos]) > prefix_len)
        )
        if prefix_transformed:
            if after_pos < cred_fail_xform_end:
                return
        elif after_pos < cred_fail_raw_end or after_pos < cred_fail_xform_end:
            return

        p = after_pos
        has_non_space_body = False
        has_non_star = False
        has_dot = False
        last_body_end = -1
        dot_run_start_end = -1  # end position right before trailing '.' run
        while p < n:
            nfa_tail_steps += 1
            if nfa_tail_steps > max_nfa_tail_steps:
                nfa_budget_exceeded = True
                return
            m_fast = match_fast_cred(s, p)
            if m_fast is not None:
                chunk_end = m_fast.end()
                chunk = s[p:chunk_end]
                has_non_space_body = True
                if not has_dot and "." in chunk:
                    has_dot = True
                if not has_non_star and chunk.strip("*.") != "":
                    has_non_star = True
                no_dot = chunk.rstrip(".")
                if no_dot:
                    dot_run_start_end = p + len(no_dot)
                elif dot_run_start_end < 0:
                    dot_run_start_end = p
                last_body_end = chunk_end
                p = chunk_end
                continue
            if _is_ctrl_at(p):
                nxt, sw, _, is_body_sw = _parse_ctrl(p)
                if nxt <= p:
                    break
                if is_body_sw and sw is not None:
                    has_non_space_body = True
                    has_non_star = True
                    last_body_end = nxt
                    dot_run_start_end = nxt
                    p = nxt
                    continue
                p = _skip_pure_ctrls(p)
                continue
            ch = s[p]
            if ch == "%":
                if _is_valid_percent_at(s, p):
                    dec_b = (_hex_value(s[p + 1]) << 4) | _hex_value(s[p + 2])
                    if dec_b == 0x20 and prefix_transformed and not has_non_space_body:
                        p += 3
                        continue
                    if (
                        dec_b <= 0x20
                        or dec_b == 0x7F
                        or (dec_b < 0x80 and chr(dec_b) in _CREDENTIAL_DELIMITERS)
                    ):
                        break
                    has_non_space_body = True
                    has_non_star = True
                    p += 3
                    last_body_end = p
                    dot_run_start_end = p
                    continue
                has_non_space_body = True
                has_non_star = True
                p += 1
                last_body_end = p
                dot_run_start_end = p
                continue
            if ch == "\\":
                nxt_bs = _consume_non_delimiter_backslash_escape(s, p, n)
                if nxt_bs > p:
                    has_non_space_body = True
                    has_non_star = True
                    p = nxt_bs
                    last_body_end = p
                    dot_run_start_end = p
                    continue
                break
            break

        if not has_non_space_body or last_body_end <= after_pos:
            if prefix_transformed:
                if p > cred_fail_xform_end:
                    cred_fail_xform_end = p
            elif p > cred_fail_raw_end:
                cred_fail_raw_end = p
            return
        emit_end = last_body_end
        if (
            (p == n or (not _is_ctrl_at(p) and not _is_credential_body_char(s[p])))
            and dot_run_start_end > after_pos
            and dot_run_start_end < last_body_end
        ):
            emit_end = dot_run_start_end

        if not has_non_star:
            # Zero-FP on masked keys (e.g. pk_test_\x1b[K****): only emit if untrimmed '.' remains.
            if emit_end <= after_pos or not has_dot or "." not in s[after_pos:emit_end]:
                if prefix_transformed:
                    if p > cred_fail_xform_end:
                        cred_fail_xform_end = p
                elif p > cred_fail_raw_end:
                    cred_fail_raw_end = p
                return

        out_spans.append((os_[start_pos], oe_[emit_end - 1]))
        if emit_end > cred_emitted_end:
            cred_emitted_start = start_pos
            cred_emitted_end = emit_end
        elif start_pos < cred_emitted_start:
            cred_emitted_start = start_pos

    def _emit_auth_tail(scheme_tag: str, scheme_start_pos: int, after_pos: int) -> None:
        nonlocal auth_emitted_start, auth_emitted_end, basic_invalid_pct_end, auth_dot_only_end
        nonlocal raw_qt, view_qt, raw_idx, nfa_tail_steps, nfa_budget_exceeded
        if nfa_budget_exceeded:
            return
        p = _skip_ctrls(after_pos)
        if p >= n or (s[p] not in _AUTH_SEPARATORS and s[p] != ":"):
            return
        p = _skip_auth_seps(p)
        if p >= n:
            return

        hdr_clean: str | None = None
        is_auth_hdr = False
        is_non_auth_json_key = False

        for _retry in range(2):
            quoted = False
            quote_ch = ""
            quote_lvl = 0
            if s[p] in ('"', "'"):
                q_lvl = lvl[p]
                if q_lvl == 0:
                    quoted = True
                    quote_ch = s[p]
                    quote_lvl = 0
                else:
                    if view_qt is None:
                        view_qt = _QuoteTracker(view)
                    view_qt.advance_to(p)
                    if not view_qt.is_open(s[p], _QUOTE_DECODED, q_lvl):
                        quoted = True
                        quote_ch = s[p]
                        quote_lvl = q_lvl
            if quoted:
                p = _skip_pure_ctrls(p + 1)
            val_start = p
            if val_start >= n:
                return
            if _is_adjacent_auth_scheme(s, val_start, n):
                return
            if not quoted and auth_emitted_start <= val_start < auth_emitted_end:
                return
            if not quoted and scheme_tag == "basic" and val_start < basic_invalid_pct_end:
                return
            if not quoted and val_start < auth_dot_only_end:
                return
            seen_key = (scheme_tag, val_start, quoted)
            if seen_key in auth_tail_seen:
                return
            auth_tail_seen.add(seen_key)

            vis_chars: list[str] = []
            vis_starts: list[int] = []
            vis_ends: list[int] = []
            basic_seen_eq = False
            all_from_swallowed = True
            fast_non_basic = scheme_tag != "basic"
            while p < n:
                nfa_tail_steps += 1
                if nfa_tail_steps > max_nfa_tail_steps:
                    nfa_budget_exceeded = True
                    return
                if fast_non_basic:
                    m_fast = match_fast_cred(s, p)
                    if m_fast is not None:
                        f_end = m_fast.end()
                        all_from_swallowed = False
                        if (
                            not quoted
                            and f_end - p > 64
                            and s[f_end - 1] == "."
                            and (
                                f_end == n
                                or (not _is_ctrl_at(f_end) and not _is_credential_body_char(s[f_end]))
                            )
                        ):
                            f_keep = p + len(s[p:f_end].rstrip("."))
                            if f_keep > p:
                                vis_chars.extend(s[p:f_keep])
                                vis_starts.extend(range(p, f_keep))
                                vis_ends.extend(range(p + 1, f_keep + 1))
                            p = f_end
                            break
                        vis_chars.extend(s[p:f_end])
                        vis_starts.extend(range(p, f_end))
                        vis_ends.extend(range(p + 1, f_end + 1))
                        p = f_end
                        continue
                else:
                    m_fast = match_fast_basic(s, p)
                    if m_fast is not None:
                        f_end = m_fast.end()
                        all_from_swallowed = False
                        vis_chars.extend(s[p:f_end])
                        vis_starts.extend(range(p, f_end))
                        vis_ends.extend(range(p + 1, f_end + 1))
                        p = f_end
                        continue
                if _is_ctrl_at(p):
                    nxt, sw, _, is_body_sw = _parse_ctrl(p)
                    if nxt <= p:
                        break
                    if is_body_sw and sw is not None:
                        vis_chars.append(sw)
                        vis_starts.append(p)
                        vis_ends.append(nxt)
                        p = nxt
                        continue
                    p = _skip_pure_ctrls(p)
                    continue
                ch = s[p]
                if quoted and ch == quote_ch and (quote_lvl == 0 or lvl[p] == quote_lvl or lvl[p] == 0):
                    break
                if s.startswith(REDACTED, p):
                    all_from_swallowed = False
                    r_len = len(REDACTED)
                    vis_chars.extend(REDACTED)
                    vis_starts.extend(range(p, p + r_len))
                    vis_ends.extend(range(p + 1, p + r_len + 1))
                    p += r_len
                    continue
                if _is_credential_body_char(ch):
                    all_from_swallowed = False
                    if scheme_tag == "basic" and not quoted:
                        if ch == "=" and len(vis_chars) <= _MAX_CHALLENGE_PARAM_LEN:
                            basic_seen_eq = True
                        if not _is_basic_token_char(_ord(ch)) and not basic_seen_eq:
                            if ch == "%" and not _is_valid_percent_at(s, p):
                                if p > basic_invalid_pct_end:
                                    basic_invalid_pct_end = p
                                return
                            break
                    vis_chars.append(ch)
                    vis_starts.append(p)
                    vis_ends.append(p + 1)
                    p += 1
                    continue
                if ch == "\\":
                    if vis_chars and _is_auth_prose_word("".join(vis_chars)):
                        break
                    nxt_bs = _consume_non_delimiter_backslash_escape(s, p, n)
                    if nxt_bs > p:
                        if scheme_tag == "basic" and not quoted and not basic_seen_eq:
                            break
                        all_from_swallowed = False
                        vis_chars.extend(s[p:nxt_bs])
                        vis_starts.extend(range(p, nxt_bs))
                        vis_ends.extend(range(p + 1, nxt_bs + 1))
                        p = nxt_bs
                        continue
                    break
                break

            if not vis_chars:
                if not quoted and p > auth_dot_only_end and p > val_start:
                    auth_dot_only_end = p
                return
            core_len = len(vis_chars)
            if p == n or (not _is_ctrl_at(p) and not _is_credential_body_char(s[p])):
                while core_len > 0 and vis_chars[core_len - 1] == ".":
                    core_len -= 1
            if core_len <= 0:
                if not quoted and p > auth_dot_only_end:
                    auth_dot_only_end = p
                return

            token = "".join(vis_chars[:core_len])
            core_end = vis_ends[core_len - 1]
            if _is_redacted_placeholder_token(token):
                return

            # Resolve optional RFC 9110 BWS (SP/HTAB + pure controls) around single '='.
            param_end = -1
            eq_pos = -1
            val_pos = -1
            param_name_lo = ""
            if not quoted and has_eq_in_s:
                if (
                    core_len >= 2
                    and token[-1] == "="
                    and token[-2] != "="
                    and (core_end >= n or s[core_end] != "=")
                ):
                    param_end = vis_ends[core_len - 2]
                    eq_pos = core_end - 1
                    val_pos = _skip_auth_bws(core_end)
                    if core_len - 1 <= _MAX_CHALLENGE_PARAM_LEN:
                        param_name_lo = token[:-1].lower()
                elif (
                    "=" not in token
                    and p < n
                    and (s[p] in (" ", "\t") or _is_ctrl_at(p))
                ):
                    eq_cand = _skip_auth_bws(p)
                    if eq_cand < n and s[eq_cand] == "=" and (eq_cand + 1 >= n or s[eq_cand + 1] != "="):
                        param_end = core_end
                        eq_pos = eq_cand
                        val_pos = _skip_auth_bws(eq_cand + 1)
                        if core_len <= _MAX_CHALLENGE_PARAM_LEN:
                            param_name_lo = token.lower()

            if not quoted and ("=" in token or eq_pos >= 0):
                if hdr_clean is None:
                    hdr_clean = _clean_header_context_raw(s, scheme_start_pos)
                    is_auth_hdr = _is_preceded_by_authorization_header_raw(s, scheme_start_pos)
                    is_non_auth_json_key = _is_preceded_by_non_authenticate_json_key(
                        hdr_clean, len(hdr_clean)
                    )
                if not is_auth_hdr and scheme_tag in ("basic", "bearer"):
                    if eq_pos >= 0 and param_name_lo in CHALLENGE_PARAM_NAMES:
                        if raw_qt is None:
                            raw_qt = _QuoteTracker(raw_view)
                        if view_qt is None:
                            view_qt = _QuoteTracker(view)
                        orig_pos = os_[scheme_start_pos]
                        while raw_idx < raw_len and raw_os[raw_idx] < orig_pos:
                            raw_idx += 1
                        raw_qt.advance_to(raw_idx)
                        view_qt.advance_to(scheme_start_pos)
                        if _is_rfc9110_challenge_param_at(
                            view,
                            raw_qt,
                            view_qt,
                            val_start,
                            core_end,
                            scheme_start=scheme_start_pos,
                            hdr_clean=hdr_clean,
                            param_end=param_end,
                            eq_pos=eq_pos,
                            val_pos=val_pos,
                        ):
                            return
                    else:
                        eq_limit = min(core_len, _MAX_CHALLENGE_PARAM_LEN + 1)
                        eq_idx = token.find("=", 0, eq_limit)
                        if (
                            eq_idx > 0
                            and eq_idx + 1 < core_len
                            and token[eq_idx + 1] != "="
                            and token[:eq_idx].lower() in CHALLENGE_PARAM_NAMES
                            and not is_non_auth_json_key
                            and _is_strict_unquoted_challenge_value(token, eq_idx + 1, core_len)
                        ):
                            return

            span_end = core_end
            can_extend_param = (
                not quoted
                and eq_pos >= 0
                and val_pos < n
                and (
                    is_auth_hdr
                    or (
                        scheme_tag in ("basic", "bearer")
                        and param_name_lo in CHALLENGE_PARAM_NAMES
                    )
                )
            )
            ext_end = core_end
            if can_extend_param:
                cached_ext = auth_ext_cache.get(val_pos)
                if cached_ext is None:
                    cached_ext = _extend_param_value_span(s, val_pos, n)
                    auth_ext_cache[val_pos] = cached_ext
                if cached_ext > val_pos:
                    ext_end = cached_ext
                elif is_auth_hdr:
                    empty_end = _consume_empty_quoted_param(s, val_pos, n)
                    if empty_end > val_pos:
                        ext_end = empty_end
            if is_auth_hdr and not quoted:
                list_end = _extend_auth_header_param_list(
                    s, ext_end, n, allow_obs_fold=True, allow_bare_tokens=True, is_auth_hdr=True
                )
                if list_end > ext_end:
                    ext_end = list_end
            if ext_end > core_end:
                span_end = ext_end
                should = True
            elif scheme_tag == "basic":
                basic_len = 0
                while basic_len < core_len and _is_basic_token_char(_ord(token[basic_len])):
                    basic_len += 1
                if basic_len < core_len:
                    if token[basic_len] == "%" and not _is_valid_percent_at(s, vis_starts[basic_len]):
                        if not quoted and vis_starts[basic_len] > basic_invalid_pct_end:
                            basic_invalid_pct_end = vis_starts[basic_len]
                        return
                    if basic_len <= 0:
                        return
                    span_end = vis_ends[basic_len - 1]
                    token = token[:basic_len]
                should = _looks_like_basic_token(token)
            elif scheme_tag == "hmac":
                should = (not _is_auth_prose_word(token)) and (":" in token or len(token) >= 6)
            else:
                should = _looks_like_bearer_token(token)

            if should:
                out_spans.append((os_[val_start], oe_[span_end - 1]))
                if not quoted and span_end > auth_emitted_end:
                    auth_emitted_start = val_start
                    auth_emitted_end = span_end
                return

            if (
                _retry == 0
                and not quoted
                and all_from_swallowed
                and core_len == 1
                and p < n
                and (s[p] in _AUTH_SEPARATORS or s[p] == ":")
            ):
                p = _skip_auth_seps(p)
                if p < n:
                    continue
            return

    def _emit_v1_tail(start_pos: int, after_pos: int) -> None:
        nonlocal v1_emitted_end, v1_fail_unquoted_end, nfa_tail_steps, nfa_budget_exceeded
        if nfa_budget_exceeded:
            return
        if after_pos < v1_emitted_end:
            return
        p = _skip_ctrls(after_pos)
        if p < n and s[p] in ('"', "'"):
            q_close = s[p]
            has_open_or_gap = (
                (start_pos in swallowed_starts)
                or (start_pos > 0 and s[start_pos - 1] == q_close)
                or (start_pos == 0 and os_[0] > 0)
                or (start_pos > 0 and (os_[start_pos] > oe_[start_pos - 1] or _is_ctrl_at(start_pos - 1)))
            )
            if has_open_or_gap:
                p = _skip_ctrls(p + 1)
        p = _skip_v1_ws(p)
        if p >= n or s[p] not in ("=", ":"):
            return
        p = _skip_v1_ws(p + 1)
        quoted = p < n and s[p] in ('"', "'")
        quote_ch = s[p] if quoted else ""
        if quoted:
            p = _skip_v1_ws(p + 1)
        hex_scan_start = p
        if not quoted and hex_scan_start < v1_fail_unquoted_end:
            return
        v1_key = (hex_scan_start, quoted, quote_ch)
        if v1_key in v1_tail_seen:
            return
        v1_tail_seen.add(v1_key)

        hex_start = -1
        hex_end = -1
        hex_len = 0
        while p < n:
            nfa_tail_steps += 1
            if nfa_tail_steps > max_nfa_tail_steps:
                nfa_budget_exceeded = True
                return
            if _is_ctrl_at(p):
                nxt, _, hlen, _ = _parse_ctrl(p)
                if nxt <= p:
                    break
                if hlen > 0:
                    if hex_start < 0:
                        hex_start = p
                    hex_len += hlen
                    hex_end = nxt
                    p = nxt
                else:
                    p = _skip_non_hex_ctrls(p)
                continue
            if _is_hex_code(_ord(s[p])):
                if hex_start < 0:
                    hex_start = p
                hex_len += 1
                hex_end = p + 1
                p += 1
                continue
            break
        if hex_start < 0 or hex_end < 0:
            if not quoted and p > v1_fail_unquoted_end:
                v1_fail_unquoted_end = p
            return
        right_p = _skip_v1_ws(p) if quoted else _skip_ctrls(p)
        right_ok = (
            right_p == n
            or (quoted and s[right_p] == quote_ch)
            or not _is_ascii_alnum(_ord(s[right_p]))
        )
        if hex_len >= 64 or (hex_len >= 16 and right_ok):
            out_spans.append((os_[hex_start], oe_[hex_end - 1]))
            if hex_end > v1_emitted_end:
                v1_emitted_end = hex_end
        elif not quoted and p > v1_fail_unquoted_end:
            v1_fail_unquoted_end = p

    active_b: dict[int, int] = {}
    active_e: dict[int, int] = {}
    last_normal_was_alnum = False
    trie_next = _SELECTIVE_TRIE_NEXT
    trie_kind = _SELECTIVE_TRIE_KIND
    trie_name = _SELECTIVE_TRIE_NAME
    root_next = _SELECTIVE_ROOT_NEXT
    builtin_chars = _SELECTIVE_BUILTIN_CHARS

    i = 0
    next_trig_pos = -1
    post_ctrl_scan_until = -1
    while i < n:
        if nfa_budget_exceeded:
            return True
        if not active_b and not active_e:
            if stop_after >= 0 and i >= stop_after:
                break
            # Early O(1) exit ONLY when an actually emitted span covers the entire remainder [i, n).
            if (
                (cred_emitted_end >= n and 0 <= cred_emitted_start <= i)
                or (auth_emitted_end >= n and 0 <= auth_emitted_start <= i)
            ):
                break
            # When only built-in scanning is active, skip the deep interior of an already-emitted
            # contiguous span while leaving a full 64-char seam before its end for any cross-boundary v1=/prefix.
            if exp_next is None:
                skip_to = i
                if 0 <= cred_emitted_start <= i and (cred_emitted_end - 64) > skip_to:
                    skip_to = cred_emitted_end - 64
                if 0 <= auth_emitted_start <= i and (auth_emitted_end - 64) > skip_to:
                    skip_to = auth_emitted_end - 64
                if skip_to > i:
                    if stop_after >= 0 and skip_to >= stop_after:
                        break
                    i = skip_to
                    last_normal_was_alnum = (
                        (i > 0) and (not _is_ctrl_at(i - 1)) and _is_ascii_alnum(_ord(s[i - 1]))
                    )
                    continue
            if i >= post_ctrl_scan_until:
                if i > next_trig_pos:
                    if has_ident_cs_unwrap:
                        m_trig = search_trig_cs_unwrap(s, i)
                        cand_pos = m_trig.start() if m_trig is not None else n
                    else:
                        use_dig = i >= first_digit_starter
                        use_sgr = i >= first_sgr_m_starter
                        if use_dig and use_sgr:
                            m_trig = search_trig_full(s, i)
                        elif use_dig:
                            m_trig = search_trig_dig(s, i)
                        elif use_sgr:
                            m_trig = search_trig_sgr(s, i)
                        else:
                            m_trig = search_trig_core(s, i)
                        cand_pos = m_trig.start() if m_trig is not None else n
                        if not use_dig and first_digit_starter < cand_pos:
                            cand_pos = first_digit_starter
                        if not use_sgr and first_sgr_m_starter < cand_pos:
                            cand_pos = first_sgr_m_starter
                    if cand_pos >= n:
                        break
                    next_trig_pos = cand_pos
                jump_to = next_trig_pos - lookback
                if jump_to > i:
                    if stop_after >= 0 and jump_to >= stop_after:
                        break
                    i = jump_to
                    last_normal_was_alnum = (
                        (i > 0) and (not _is_ctrl_at(i - 1)) and _is_ascii_alnum(_ord(s[i - 1]))
                    )

        ch = s[i]
        ch_code = _ord(ch)
        if not ((0x20 <= ch_code <= 0x7E) or ch_code in (0x09, 0x0A, 0x0D)) and (
            ch_code <= 0x1F
            or (0x7F <= ch_code <= 0x9F)
            or ch_code == 0x2028
            or ch_code == 0x2029
            or ch_code == 0xFFFD
            or (0xD800 <= ch_code <= 0xDFFF)
        ):
            # Fast skip consecutive 2-byte digit ESC runs when no active match can start with a digit.
            if (
                not active_b
                and not active_e
                and ch_code == 0x1B
                and i + 1 < n
                and 0x30 <= _ord(s[i + 1]) <= 0x39
                and (exp_root is None or s[i + 1] not in exp_root)
            ):
                m_dig = match_digit_esc_run(s, i)
                if m_dig is not None:
                    last_normal_was_alnum = False
                    i = m_dig.end()
                    continue

            full_end, swallowed, _, _ = _parse_ctrl(i)
            if full_end <= i:
                last_normal_was_alnum = False
                i += 1
                continue
            # Control sequence creates a left boundary for both any swallowed ident char AND the following char.
            last_normal_was_alnum = False
            if swallowed is not None:
                if has_eq_in_s and (full_end + 64) > post_ctrl_scan_until:
                    post_ctrl_scan_until = full_end + 64
                swallow_pos = full_end - 1
                if check_builtin:
                    sw_lo = swallowed.lower()
                    if active_b or sw_lo in root_next:
                        adds_b: list[tuple[int, int]] | None = None
                        if active_b:
                            for st, sp in active_b.items():
                                nxt = trie_next[st].get(sw_lo)
                                if nxt is not None:
                                    prev_sp = active_b.get(nxt)
                                    if prev_sp is None or sp < prev_sp:
                                        if adds_b is None:
                                            adds_b = [(nxt, sp)]
                                        else:
                                            adds_b.append((nxt, sp))
                        r_nxt = root_next.get(sw_lo)
                        if r_nxt is not None:
                            prev_sp = active_b.get(r_nxt)
                            if prev_sp is None or swallow_pos < prev_sp:
                                swallowed_starts.add(swallow_pos)
                                if adds_b is None:
                                    adds_b = [(r_nxt, swallow_pos)]
                                else:
                                    adds_b.append((r_nxt, swallow_pos))
                        if adds_b is not None:
                            for nxt, sp in adds_b:
                                prev_sp = active_b.get(nxt)
                                if prev_sp is None or sp < prev_sp:
                                    knd = trie_kind[nxt]
                                    if knd == _SELECTIVE_KIND_CRED:
                                        _emit_cred_tail(sp, full_end, len(trie_name[nxt]))
                                    elif knd == _SELECTIVE_KIND_AUTH:
                                        _emit_auth_tail(trie_name[nxt], sp, full_end)
                                    elif knd == _SELECTIVE_KIND_V1:
                                        _emit_v1_tail(sp, full_end)
                                    else:
                                        active_b[nxt] = sp
                if exp_next is not None and exp_end is not None and exp_root is not None:
                    adds_e: list[tuple[int, int]] | None = None
                    if active_e:
                        for st, sp in active_e.items():
                            nxt = exp_next[st].get(swallowed)
                            if nxt is not None:
                                prev_sp = active_e.get(nxt)
                                if prev_sp is None or sp < prev_sp:
                                    if adds_e is None:
                                        adds_e = [(nxt, sp)]
                                    else:
                                        adds_e.append((nxt, sp))
                    r_e = exp_root.get(swallowed)
                    if r_e is not None:
                        prev_sp = active_e.get(r_e)
                        if prev_sp is None or swallow_pos < prev_sp:
                            if adds_e is None:
                                adds_e = [(r_e, swallow_pos)]
                            else:
                                adds_e.append((r_e, swallow_pos))
                    if adds_e is not None:
                        for nxt, sp in adds_e:
                            prev_sp = active_e.get(nxt)
                            if prev_sp is None or sp < prev_sp:
                                active_e[nxt] = sp
                                if exp_end[nxt]:
                                    out_spans.append((os_[sp], oe_[full_end - 1]))
                        if len(active_e) > _MAX_SELECTIVE_EXPLICIT_STATES:
                            return True
            i = full_end
            continue

        nxt_i = i + 1
        if check_builtin:
            if active_b or not last_normal_was_alnum:
                ch_lo = ch.lower()
                if ch_lo in builtin_chars:
                    new_b: dict[int, int] = {}
                    if active_b:
                        for st, sp in active_b.items():
                            nxt = trie_next[st].get(ch_lo)
                            if nxt is not None:
                                prev_sp = new_b.get(nxt)
                                if prev_sp is None or sp < prev_sp:
                                    new_b[nxt] = sp
                    if not last_normal_was_alnum:
                        r_nxt = root_next.get(ch_lo)
                        if r_nxt is not None:
                            prev_sp = new_b.get(r_nxt)
                            if prev_sp is None or i < prev_sp:
                                new_b[r_nxt] = i
                    if new_b:
                        for st, sp in list(new_b.items()):
                            knd = trie_kind[st]
                            if knd == _SELECTIVE_KIND_CRED:
                                _emit_cred_tail(sp, nxt_i, len(trie_name[st]))
                                new_b.pop(st, None)
                            elif knd == _SELECTIVE_KIND_AUTH:
                                _emit_auth_tail(trie_name[st], sp, nxt_i)
                                new_b.pop(st, None)
                            elif knd == _SELECTIVE_KIND_V1:
                                _emit_v1_tail(sp, nxt_i)
                                new_b.pop(st, None)
                    active_b = new_b
                elif active_b:
                    active_b = {}
        if exp_next is not None and exp_end is not None and exp_root is not None:
            if active_e or ch in exp_root:
                new_e: dict[int, int] = {}
                if active_e:
                    for st, sp in active_e.items():
                        nxt = exp_next[st].get(ch)
                        if nxt is not None:
                            prev_sp = new_e.get(nxt)
                            if prev_sp is None or sp < prev_sp:
                                new_e[nxt] = sp
                r_e = exp_root.get(ch)
                if r_e is not None:
                    prev_sp = new_e.get(r_e)
                    if prev_sp is None or i < prev_sp:
                        new_e[r_e] = i
                if len(new_e) > _MAX_SELECTIVE_EXPLICIT_STATES:
                    return True
                for st, sp in new_e.items():
                    if exp_end[st]:
                        out_spans.append((os_[sp], oe_[nxt_i - 1]))
                active_e = new_e
        last_normal_was_alnum = (
            (0x30 <= ch_code <= 0x39) or (0x41 <= ch_code <= 0x5A) or (0x61 <= ch_code <= 0x7A)
        )
        i = nxt_i

    return nfa_budget_exceeded


@lru_cache(maxsize=None)
def _get_stage2_esc2_regex(mode_2byte: int) -> re.Pattern[str]:
    """Stage-2 regex: strips 2-byte ECMA-48 ESC according to ``mode_2byte`` + all remaining controls."""
    if mode_2byte == _ESC2_NON_IDENT:
        esc2 = r"\x1b[:;<=>?@\\`{|}~]"
    elif mode_2byte == _ESC2_VT100:
        esc2 = r"\x1b[78:;<=>?@\\`{|}~]"
    elif mode_2byte == _ESC2_NON_ALPHA:
        esc2 = r"\x1b[0-9:;<=>?@\\`{|}~]"
    else:
        esc2 = r"\x1b[0-9:;<=>?@A-OQ-WYZa-z\\`{|}~]"
    return re.compile(
        esc2 + r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]"
    )


def _find_last_ctrl_index(s: str, min_idx: int = 0) -> int:
    """Find the last control-character index ``>= min_idx`` in C-speed reverse 4 KB blocks."""
    end = len(s)
    search = _ANY_CTRL_ONLY_RE.search
    block = 4096
    while end > min_idx:
        start = max(min_idx, end - block)
        if search(s, start, end) is not None:
            for idx in range(end - 1, start - 1, -1):
                code = ord(s[idx])
                if (
                    (code <= 0x1F and code not in (0x09, 0x0A, 0x0D))
                    or (0x7F <= code <= 0x9F)
                    or code in (0x2028, 0x2029, 0xFFFD)
                    or (0xD800 <= code <= 0xDFFF)
                ):
                    return idx
        end = start
    return -1


_AUTHENTICATE_HEADER_NAMES: frozenset[str] = frozenset(
    {"www-authenticate", "proxy-authenticate"}
)
_ANSI_HDR_STRIP_RE = re.compile(
    r"\x1b\[[0-9:;<=>?]*[\x20-\x2f]*[\x40-\x7e]"
    r"|\x9b[0-9:;<=>?]*[\x20-\x2f]*[\x40-\x7e]"
    r"|(?:\x1b\]|\x9d)[^\x07\x0a\x0d\x1b\x9c]*(?:\x07|\x1b\\|\x9c)"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x0a\x0d\x1b\x9c]*(?:\x1b\\|\x9c)"
    r"|\x1b[\x20-\x2f]{1,16}[\x30-\x7e]"
    r"|\x1b\[[0-9:;<=>?]*[\x20-\x2f]*$"
    r"|\x9b[0-9:;<=>?]*[\x20-\x2f]*$"
    r"|\x1b[\x20-\x2f]*$"
    r"|\x1b[\x30-\x5a\x5c-\x7e]"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]"
)
_ANSI_HDR_PRESERVE_CSI_FINAL_RE = re.compile(
    r"(?:\x1b\[|\x9b)[0-9:;<=>?]*[\x20-\x2f]*([A-Za-z_])"
)


def _clean_header_context_raw(s: str, scheme_start: int) -> str:
    """Return bounded O(1) lowercase ANSI-stripped lookback context right before ``scheme_start``."""
    win_start = max(0, scheme_start - 160)
    win = s[win_start:scheme_start]
    if _ANY_CTRL_ONLY_RE.search(win) is not None:
        win = _ANSI_HDR_STRIP_RE.sub("", win)
    return win.lower()


def _extract_preceding_json_key(s_lower: str, scheme_start: int) -> str | None:
    """Return lowercased JSON key name if ``scheme_start`` immediately starts a JSON ``\"key\":\"...\"`` value."""
    p = scheme_start - 1
    while p >= 0 and s_lower[p] in (" ", "\t"):
        p -= 1
    if p < 0 or s_lower[p] not in ('"', "'"):
        return None
    q_val = s_lower[p]
    p -= 1
    while p >= 0 and s_lower[p] == "\\":
        p -= 1
    while p >= 0 and s_lower[p] in (" ", "\t"):
        p -= 1
    if p < 0 or s_lower[p] != ":":
        return None
    p -= 1
    while p >= 0 and s_lower[p] in (" ", "\t"):
        p -= 1
    if p < 0 or s_lower[p] not in ('"', "'"):
        return None
    q_key = s_lower[p]
    if q_key != q_val:
        return None
    p -= 1
    while p >= 0 and s_lower[p] == "\\":
        p -= 1
    key_end = p + 1
    key_min = max(0, key_end - 64)
    k = p
    while k >= key_min and s_lower[k] not in (q_key, "\n", "\r", "{", "}", ",", ":"):
        k -= 1
    if k < 0 or s_lower[k] != q_key:
        return None
    key_start = k + 1
    if key_start >= key_end:
        return None
    return s_lower[key_start:key_end].strip()


def _is_preceded_by_non_authenticate_json_key(s_lower: str, scheme_start: int) -> bool:
    """Return True when ``scheme_start`` begins a JSON string field whose key is NOT Authenticate."""
    if scheme_start <= 0 or s_lower[scheme_start - 1] not in ('"', "'", " ", "\t"):
        return False
    key = _extract_preceding_json_key(s_lower, scheme_start)
    return key is not None and key not in _AUTHENTICATE_HEADER_NAMES


def _is_preceded_by_authenticate_on_same_field(s_lower: str, scheme_start: int) -> bool:
    """Return True iff ``WWW-Authenticate`` or ``Proxy-Authenticate`` immediately precedes ``scheme_start`` on the same field."""
    key = _extract_preceding_json_key(s_lower, scheme_start)
    if key is not None:
        return key in _AUTHENTICATE_HEADER_NAMES
    p = scheme_start - 1
    while p >= 0 and s_lower[p] in (" ", "\t"):
        p -= 1
    if p < 0 or s_lower[p] != ":":
        return False
    p -= 1
    while p >= 0 and s_lower[p] in (" ", "\t"):
        p -= 1
    end_hdr = p + 1
    for hdr_name in ("www-authenticate", "proxy-authenticate"):
        hlen = len(hdr_name)
        if end_hdr >= hlen and s_lower.endswith(hdr_name, 0, end_hdr):
            before = end_hdr - hlen
            if before == 0 or not _is_ascii_alnum(ord(s_lower[before - 1])):
                return True
    return False


_AUTH_PARAM_KEY_EQ_CRLF_RE = re.compile(
    r"([A-Za-z0-9!#$%&'*\-^_`|~.+]+)"
    r"[ \t]*(?:(?:\r\n|[\r\n])[ \t]+)*="
    r"([ \t\r\n=]*)",
    re.ASCII,
)
_AUTH_PARAM_KEY_EQ_LINE_RE = re.compile(
    r"([A-Za-z0-9!#$%&'*\-^_`|~.+]+)"
    r"[ \t]*="
    r"([ \t=]*)",
    re.ASCII,
)
_AUTH_HDR_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])authorization\\*[\"']?[ \t]*[:=]"
    r"[ \t]*(?:(?:\r\n|[\r\n])[ \t]+)*"
    r"(?:\\*[\"'][ \t]*(?:(?:\r\n|[\r\n])[ \t]+)*)?\Z",
    re.ASCII,
)
_EQ_CHUNK_4096 = "=" * 4096
_WS_SP_RE = re.compile(r"[ \t]+", re.ASCII)
_WS_CRLF_RE = re.compile(r"[ \t\r\n]+", re.ASCII)
_WS_EQ_SP_RE = re.compile(r"[ \t=]+", re.ASCII)
_WS_EQ_CRLF_RE = re.compile(r"[ \t\r\n=]+", re.ASCII)


def _resolve_auth_param_eq(
    s: str,
    tok_start: int,
    core_end: int,
    n: int,
    *,
    allow_crlf: bool = False,
    allow_multi_eq: bool = False,
) -> tuple[int, int, int] | None:
    """Resolve ``param BWS "=" BWS`` around ``core_end``, returning ``(param_end, eq_pos, val_pos)``."""
    if core_end <= tok_start:
        return None
    ws_re = _WS_CRLF_RE if allow_crlf else _WS_SP_RE
    after_eq_re = (
        (_WS_EQ_CRLF_RE if allow_crlf else _WS_EQ_SP_RE)
        if allow_multi_eq
        else ws_re
    )
    if s[core_end - 1] == "=":
        if allow_multi_eq:
            eq_pos = core_end - 1
            while eq_pos - 4096 >= tok_start and s[eq_pos - 4096 : eq_pos] == _EQ_CHUNK_4096:
                eq_pos -= 4096
            while eq_pos > tok_start and s[eq_pos - 1] == "=":
                eq_pos -= 1
            if eq_pos <= tok_start:
                return None
            p = core_end
        else:
            if core_end - 1 <= tok_start:
                return None
            if s[core_end - 2] == "=" or (core_end < n and s[core_end] == "="):
                return None
            eq_pos = core_end - 1
            p = core_end
        m_after = after_eq_re.match(s, p)
        if m_after is not None:
            p_end = m_after.end()
            crossed_crlf = allow_crlf and ("\r" in s[p:p_end] or "\n" in s[p:p_end])
            p = p_end
        else:
            crossed_crlf = False
        if crossed_crlf:
            if p >= n:
                return None
            if s[p] not in ('"', "'", "\\") and _HTTP_HEADER_LINE_START_RE.match(s, p) is not None:
                return None
        return (eq_pos, eq_pos, p)
    if core_end < n:
        m_ws = ws_re.match(s, core_end)
        if m_ws is not None:
            p = m_ws.end()
            if p < n and s[p] == "=" and (allow_multi_eq or p + 1 >= n or s[p + 1] != "="):
                q = p + 1
                m_after = after_eq_re.match(s, q)
                if m_after is not None:
                    q_end = m_after.end()
                    crossed_crlf = allow_crlf and ("\r" in s[q:q_end] or "\n" in s[q:q_end])
                    q = q_end
                else:
                    crossed_crlf = False
                if crossed_crlf:
                    if q >= n:
                        return None
                    if s[q] not in ('"', "'", "\\") and _HTTP_HEADER_LINE_START_RE.match(s, q) is not None:
                        return None
                return (core_end, p, q)
    return None


_DQ_SPAN_CHUNK_RE = re.compile(r'[^"\\\r\n]+')
_SQ_SPAN_CHUNK_RE = re.compile(r"[^'\\\r\n]+")


def _extend_quoted_param_span(s: str, val_pos: int, n: int) -> int:
    """Extend a ``param=`` span across an immediately following non-empty raw or escaped quoted value."""
    if val_pos >= n:
        return val_pos
    ch = s[val_pos]
    if ch in ('"', "'"):
        q_hdr = ch
        chunk_match = _DQ_SPAN_CHUNK_RE.match if q_hdr == '"' else _SQ_SPAN_CHUNK_RE.match
        q_end = val_pos + 1
        while q_end < n:
            mc = chunk_match(s, q_end)
            if mc is not None:
                q_end = mc.end()
                if q_end >= n:
                    break
            c = s[q_end]
            if c in ("\r", "\n") or c == q_hdr:
                break
            if c == "\\":
                bs2 = q_end
                while bs2 < n and s[bs2] == "\\":
                    bs2 += 1
                k2 = bs2 - q_end
                if (k2 & 1) == 1 and bs2 < n and s[bs2] not in ("\r", "\n"):
                    q_end = bs2 + 1
                    continue
                q_end = bs2
                continue
            q_end += 1
        if q_end <= val_pos + 1:
            return val_pos
        return (q_end + 1) if (q_end < n and s[q_end] == q_hdr) else q_end
    if ch == "\\":
        bs_end = val_pos
        while bs_end < n and s[bs_end] == "\\":
            bs_end += 1
        run_k = bs_end - val_pos
        if (run_k & 1) == 1 and bs_end < n and s[bs_end] in ('"', "'"):
            q_hdr = s[bs_end]
            chunk_match = _DQ_SPAN_CHUNK_RE.match if q_hdr == '"' else _SQ_SPAN_CHUNK_RE.match
            esc_lvl = _escaped_backslash_level(run_k)
            val_start = bs_end + 1
            q_end = val_start
            while q_end < n:
                mc = chunk_match(s, q_end)
                if mc is not None:
                    q_end = mc.end()
                    if q_end >= n:
                        break
                c = s[q_end]
                if c in ("\r", "\n"):
                    break
                if c == q_hdr:
                    # Stop before outer raw closing quote (e.g. JSON field terminator).
                    return q_end if q_end > val_start else val_pos
                if c == "\\":
                    bs2 = q_end
                    while bs2 < n and s[bs2] == "\\":
                        bs2 += 1
                    k2 = bs2 - q_end
                    if bs2 < n and s[bs2] == q_hdr and (k2 & 1) == 1:
                        c_lvl = _escaped_backslash_level(k2)
                        if c_lvl <= esc_lvl:
                            return (bs2 + 1) if q_end > val_start else val_pos
                        q_end = bs2 + 1
                        continue
                    q_end = bs2 + (1 if ((k2 & 1) == 1 and bs2 < n) else 0)
                    continue
                q_end += 1
            return q_end if q_end > val_start else val_pos
    return val_pos


def _extend_param_value_span(s: str, val_pos: int, n: int) -> int:
    """Extend a ``param BWS "=" BWS`` span across a quoted, escaped-quoted, or unquoted value."""
    if val_pos >= n:
        return val_pos
    ch = s[val_pos]
    if ch in ('"', "'", "\\"):
        q_end = _extend_quoted_param_span(s, val_pos, n)
        if q_end > val_pos:
            # Absorb any glued credential-body suffix directly attached to a closing quote
            # (e.g. `realm="Paymos".secret123`), while preserving sentence-ending trailing dots.
            p_glued = q_end
            while p_glued < n and _is_credential_body_char(s[p_glued]):
                p_glued += 1
            while p_glued > q_end and s[p_glued - 1] == ".":
                p_glued -= 1
            return p_glued if p_glued > q_end else q_end
        if ch in ('"', "'"):
            return val_pos
    # Unquoted token value (e.g. Authorization: Basic realm = SECRETTOKEN99)
    p = val_pos
    while p < n:
        if _is_credential_body_char(s[p]):
            p += 1
        elif s[p] == "\\":
            nxt_bs = _consume_non_delimiter_backslash_escape(s, p, n)
            if nxt_bs > p:
                p = nxt_bs
            else:
                break
        else:
            break
    end = p
    if end > val_pos and s[end - 1] == "." and (p == n or not _is_credential_body_char(s[p])):
        while end > val_pos and s[end - 1] == ".":
            end -= 1
    if end <= val_pos or _is_redacted_placeholder_token(s[val_pos:end]):
        return val_pos
    return end


def _consume_empty_quoted_param(s: str, val_pos: int, n: int) -> int:
    """Consume an empty raw (``""``/``''``) or escaped (``\\"\\"``) quoted param value, or return ``val_pos``."""
    if val_pos >= n:
        return val_pos
    ch = s[val_pos]
    if ch in ('"', "'") and val_pos + 1 < n and s[val_pos + 1] == ch:
        return val_pos + 2
    if ch == "\\":
        bs_e = val_pos
        while bs_e < n and s[bs_e] == "\\":
            bs_e += 1
        rk = bs_e - val_pos
        if (
            (rk & 1) == 1
            and bs_e < n
            and s[bs_e] in ('"', "'")
            and bs_e + 1 + rk < n
            and s[bs_e + 1 : bs_e + 1 + rk] == "\\" * rk
            and s[bs_e + 1 + rk] == s[bs_e]
        ):
            return bs_e + 2 + rk
    return val_pos


_SAFE_AUTH_PARAM_RUN_RE = re.compile(
    r"[ \t\r\n,;A-Za-z0-9!#$%&'*\-^_`|~.+=\"']+",
    re.ASCII,
)
_BAD_OBSFOLD_NL_RE = re.compile(r"\r[^ \t\n]|\n[^ \t]", re.ASCII)
_FAST_AUTH_ITEM_SUB_RE = re.compile(
    r"[,; \t\r\n]+"
    r"[A-Za-z0-9!#$%&'*\-^_`|~.+]+[ \t\r\n]*=[ \t\r\n=]*"
    r"(?:\"[^\"]*\"|'[^']*'|[A-Za-z0-9_+/\-:~]+(?:\.[A-Za-z0-9_+/\-:~]+)*(?=$|[ \t\r\n,;]))",
    re.ASCII,
)
_FAST_SEP_WS_ONLY_RE = re.compile(r"[,; \t\r\n]*\Z", re.ASCII)
_OWS_SEP_CRLF_RE = re.compile(r"[,; \t\r\n]+", re.ASCII)
_OWS_SEP_LINE_RE = re.compile(r"[,; \t]+", re.ASCII)
_COLON_AFTER_WS_RE = re.compile(r"[ \t]*:", re.ASCII)


def _trim_obs_fold_sep(s: str, p: int, sep_end: int, n: int) -> int:
    """Trim ``sep_end`` at the first non-obs-fold newline (halts strictly before unindented headers)."""
    if "\r" in s[p:sep_end] or "\n" in s[p:sep_end]:
        m_nl = _BAD_OBSFOLD_NL_RE.search(s, p, min(n, sep_end + 1))
        if m_nl is not None:
            nl_pos = m_nl.start()
            sep_end = nl_pos - (1 if nl_pos > p and s[nl_pos - 1] == "\r" else 0)
        while sep_end > p and s[sep_end - 1] in ("\r", "\n"):
            sep_end -= 1
    return sep_end


def _has_auth_header_param_list_item(
    s: str,
    start_end: int,
    n: int,
    *,
    allow_obs_fold: bool = True,
    allow_bare_tokens: bool = True,
    is_auth_hdr: bool = True,
) -> bool:
    """Return True if at least one `,`/`;`/BWS/`obs-fold`-separated auth-param or delimited token follows ``start_end``."""
    if start_end >= n:
        return False
    ch0 = s[start_end]
    if allow_obs_fold:
        if ch0 not in (",", ";", " ", "\t", "\r", "\n"):
            return False
        m_sep = _OWS_SEP_CRLF_RE.match(s, start_end)
    else:
        if ch0 not in (",", ";", " ", "\t"):
            return False
        m_sep = _OWS_SEP_LINE_RE.match(s, start_end)
    if m_sep is None:
        return False
    sep_end = m_sep.end()
    if allow_obs_fold:
        sep_end = _trim_obs_fold_sep(s, start_end, sep_end, n)
    if sep_end <= start_end or sep_end >= n:
        return False

    key_eq_re = _AUTH_PARAM_KEY_EQ_CRLF_RE if allow_obs_fold else _AUTH_PARAM_KEY_EQ_LINE_RE
    m = key_eq_re.match(s, sep_end)
    if m is not None:
        val_pos = m.end()
        if val_pos < n:
            after_eq = m.group(2)
            if not (
                ("\r" in after_eq or "\n" in after_eq)
                and s[val_pos] not in ('"', "'", "\\")
                and _HTTP_HEADER_LINE_START_RE.match(s, val_pos) is not None
            ):
                if _extend_param_value_span(s, val_pos, n) > val_pos:
                    return True
                if _consume_empty_quoted_param(s, val_pos, n) > val_pos:
                    return True

    if allow_bare_tokens and ("," in s[start_end:sep_end] or ";" in s[start_end:sep_end]):
        if _HTTP_HEADER_LINE_START_RE.match(s, sep_end) is not None:
            return False
        c_tok = s[sep_end]
        if c_tok in ('"', "'", "\\"):
            q_end = _extend_quoted_param_span(s, sep_end, n)
            if q_end > sep_end and _COLON_AFTER_WS_RE.match(s, q_end) is None:
                return True
        else:
            val_end = _extend_param_value_span(s, sep_end, n)
            if val_end > sep_end and (val_end >= n or s[val_end] != ":"):
                tok = s[sep_end:val_end]
                if is_auth_hdr or _looks_like_bearer_token(tok):
                    return True
    return False


def _extend_auth_header_param_list(
    s: str,
    start_end: int,
    n: int,
    *,
    allow_obs_fold: bool = True,
    allow_bare_tokens: bool = True,
    is_auth_hdr: bool = True,
    enclosing_quote: str = "",
    lvl: array | _IdentitySeq | _LazyOrigSlice | None = None,
    os_: array | _IdentitySeq | _LazyOrigSlice | None = None,
    oe_: array | _IdentitySeq | _LazyOrigSlice | None = None,
) -> int:
    """Extend an auth-param span across `,`, `;`, BWS, valid HTTP ``obs-fold``, and delimited tokens in C-speed O(N)."""
    end = start_end
    p = start_end
    sep_re = _OWS_SEP_CRLF_RE if allow_obs_fold else _OWS_SEP_LINE_RE
    key_eq_re = _AUTH_PARAM_KEY_EQ_CRLF_RE if allow_obs_fold else _AUTH_PARAM_KEY_EQ_LINE_RE
    match_sep = sep_re.match
    match_key_eq = key_eq_re.match

    if (
        allow_obs_fold
        and not enclosing_quote
        and n - p >= 256
        and s[p] in (",", ";", " ", "\t", "\r", "\n")
    ):
        m_run = _SAFE_AUTH_PARAM_RUN_RE.match(s, p)
        if m_run is not None and m_run.end() - p >= 256:
            run_end = m_run.end()
            if "\r" in s[p:run_end] or "\n" in s[p:run_end]:
                m_nl = _BAD_OBSFOLD_NL_RE.search(s, p, min(n, run_end + 1))
                if m_nl is not None:
                    nl_pos = m_nl.start()
                    run_end = nl_pos - (1 if nl_pos > p and s[nl_pos - 1] == "\r" else 0)
            while run_end > p and s[run_end - 1] in (" ", "\t", "\r", "\n", ",", ";"):
                run_end -= 1
            if run_end - p >= 256 and "=" in s[p : min(run_end, p + 256)]:
                chunk = s[p:run_end]
                rem = _FAST_AUTH_ITEM_SUB_RE.sub("", chunk)
                if len(rem) < len(chunk) and _FAST_SEP_WS_ONLY_RE.match(rem) is not None:
                    end = run_end
                    p = run_end

    def _is_raw_outer_quote_at(idx: int) -> bool:
        if not enclosing_quote or idx >= n or s[idx] != enclosing_quote:
            return False
        if lvl is not None and lvl[idx] != 0:
            return False
        if os_ is not None and oe_ is not None and (oe_[idx] - os_[idx]) != 1:
            return False
        return True

    while p < n:
        ch = s[p]
        if allow_obs_fold:
            if ch not in (",", ";", " ", "\t", "\r", "\n"):
                break
        else:
            if ch not in (",", ";", " ", "\t"):
                break
        m_sep = match_sep(s, p)
        if m_sep is None:
            break
        sep_end = m_sep.end()
        if allow_obs_fold:
            sep_end = _trim_obs_fold_sep(s, p, sep_end, n)
        if sep_end <= p or sep_end >= n:
            break
        if _is_raw_outer_quote_at(sep_end):
            break
        if s[sep_end] in _AUTH_SCHEME_FIRST_CHARS and _is_adjacent_auth_scheme(s, sep_end, n):
            break

        m = match_key_eq(s, sep_end)
        if m is not None:
            val_pos = m.end()
            if val_pos < n and not _is_raw_outer_quote_at(val_pos):
                after_eq = m.group(2)
                if not (
                    ("\r" in after_eq or "\n" in after_eq)
                    and s[val_pos] not in ('"', "'", "\\")
                    and _HTTP_HEADER_LINE_START_RE.match(s, val_pos) is not None
                ):
                    val_end = _extend_param_value_span(s, val_pos, n)
                    if (
                        val_end > val_pos
                        and enclosing_quote
                        and _is_raw_outer_quote_at(val_end - 1)
                        and lvl is not None
                        and lvl[val_pos] > 0
                    ):
                        val_end -= 1
                    if val_end <= val_pos:
                        val_end = _consume_empty_quoted_param(s, val_pos, n)
                    if val_end > val_pos:
                        end = val_end
                        p = val_end
                        continue

        if allow_bare_tokens and ("," in s[p:sep_end] or ";" in s[p:sep_end]):
            if _HTTP_HEADER_LINE_START_RE.match(s, sep_end) is not None:
                break
            c_tok = s[sep_end]
            if c_tok in ('"', "'", "\\"):
                if c_tok in ('"', "'") and _is_raw_outer_quote_at(sep_end):
                    break
                q_end = _extend_quoted_param_span(s, sep_end, n)
                if (
                    q_end > sep_end
                    and lvl is not None
                    and lvl[sep_end] > 0
                    and lvl[q_end - 1] == 0
                    and (os_ is None or oe_ is None or (oe_[q_end - 1] - os_[q_end - 1]) == 1)
                    and (enclosing_quote == "" or s[q_end - 1] == enclosing_quote)
                ):
                    q_end -= 1
                if q_end > sep_end and _COLON_AFTER_WS_RE.match(s, q_end) is None:
                    end = q_end
                    p = q_end
                    continue
            else:
                val_end = _extend_param_value_span(s, sep_end, n)
                if val_end > sep_end and (val_end >= n or s[val_end] != ":"):
                    tok = s[sep_end:val_end]
                    if is_auth_hdr or _looks_like_bearer_token(tok):
                        end = val_end
                        p = val_end
                        continue
        break
    return end


def _scan_non_header_trailing_params(
    s: str,
    sl: str,
    start_end: int,
    n: int,
) -> list[tuple[int, int]]:
    """Scan `,`/`;`/BWS-separated ``key=val`` params after a non-header Basic/Bearer challenge param.

    Skips canonical RFC 9110 ``CHALLENGE_PARAM_NAMES`` (e.g. ``charset``, ``error``) and
    returns ``(param_start, param_end)`` spans for any non-challenge param (e.g. ``id="SECRET99"``).
    """
    hits: list[tuple[int, int]] = []
    p = start_end
    match_sep = _OWS_SEP_LINE_RE.match
    match_key_eq = _AUTH_PARAM_KEY_EQ_LINE_RE.match
    while p < n:
        if s[p] not in (",", ";", " ", "\t"):
            break
        m_sep = match_sep(s, p)
        if m_sep is None:
            break
        sep_end = m_sep.end()
        if sep_end >= n:
            break
        m = match_key_eq(s, sep_end)
        if m is None:
            break
        val_pos = m.end()
        if val_pos >= n:
            break
        val_end = _extend_param_value_span(s, val_pos, n)
        if val_end <= val_pos:
            val_end = _consume_empty_quoted_param(s, val_pos, n)
            if val_end <= val_pos:
                break
        param_name = sl[sep_end : m.end(1)]
        if param_name not in CHALLENGE_PARAM_NAMES:
            hits.append((sep_end, val_end))
        p = val_end
    return hits


def _find_non_header_trailing_comma_token(
    s: str,
    start_idx: int,
    n: int,
    *,
    enclosing_quote: str = "",
    lvl: array | _IdentitySeq | _LazyOrigSlice | None = None,
    os_: array | _IdentitySeq | _LazyOrigSlice | None = None,
    oe_: array | _IdentitySeq | _LazyOrigSlice | None = None,
) -> tuple[int, int] | None:
    """After an unprefixed short/empty quoted first token, detect a comma/semicolon-chained secret token.

    Catches ``Basic "ok", "SECRET2"``, ``Bearer "ok", "SECRET2"``, ``Token "ok", "SECRET2"``,
    ``Basic "", "SECRET2"``, and ``Bearer "", "SECRET2"`` while preserving Zero-FP on
    ``WWW-Authenticate`` challenges and JSON sibling keys/array elements.
    """
    p = start_idx
    while p < n:
        if s[p] not in (",", ";", " ", "\t"):
            return None
        m_sep = _OWS_SEP_LINE_RE.match(s, p)
        if m_sep is None:
            return None
        sep_end = m_sep.end()
        sep_slice = s[p:sep_end]
        if ("," not in sep_slice and ";" not in sep_slice) or sep_end >= n:
            return None
        if (
            enclosing_quote
            and s[sep_end] == enclosing_quote
            and (lvl is None or lvl[sep_end] == 0)
            and (os_ is None or oe_ is None or (oe_[sep_end] - os_[sep_end]) == 1)
        ):
            return None
        if _HTTP_HEADER_LINE_START_RE.match(s, sep_end) is not None:
            return None
        if s[sep_end] in _AUTH_SCHEME_FIRST_CHARS and _is_adjacent_auth_scheme(s, sep_end, n):
            return None

        c_tok = s[sep_end]
        first_end = -1
        if c_tok in ('"', "'", "\\"):
            q_end = _extend_quoted_param_span(s, sep_end, n)
            if q_end <= sep_end:
                empty_next = _consume_empty_quoted_param(s, sep_end, n)
                if empty_next > sep_end and _COLON_AFTER_WS_RE.match(s, empty_next) is None:
                    p = empty_next
                    continue
                return None
            if (
                lvl is not None
                and lvl[sep_end] > 0
                and lvl[q_end - 1] == 0
                and (os_ is None or oe_ is None or (oe_[q_end - 1] - os_[q_end - 1]) == 1)
            ):
                q_end -= 1
            if q_end <= sep_end or _COLON_AFTER_WS_RE.match(s, q_end) is not None:
                return None
            # Extract unquoted interior to verify it looks like a credential token (not prose/placeholder).
            if c_tok in ('"', "'"):
                inner = (
                    s[sep_end + 1 : q_end - 1]
                    if (q_end >= sep_end + 2 and s[q_end - 1] == c_tok)
                    else s[sep_end + 1 : q_end]
                )
            else:
                bs_e = sep_end
                while bs_e < q_end and s[bs_e] == "\\":
                    bs_e += 1
                if bs_e >= q_end or s[bs_e] not in ('"', "'"):
                    return None
                q_ch = s[bs_e]
                rk = bs_e - sep_end
                in_st = bs_e + 1
                in_en = (
                    q_end - 1 - rk
                    if (
                        q_end >= in_st + 1 + rk
                        and s[q_end - 1] == q_ch
                        and s[q_end - 1 - rk : q_end - 1] == "\\" * rk
                    )
                    else q_end
                )
                inner = s[in_st:in_en]
            if not _looks_like_bearer_token(inner):
                p = q_end
                continue
            first_end = q_end
        else:
            v_end = _extend_param_value_span(s, sep_end, n)
            if v_end <= sep_end or (v_end < n and s[v_end] == ":"):
                return None
            if not _looks_like_bearer_token(s[sep_end:v_end]):
                return None
            first_end = v_end

        ext_end = _extend_auth_header_param_list(
            s,
            first_end,
            n,
            allow_obs_fold=False,
            allow_bare_tokens=True,
            is_auth_hdr=False,
            enclosing_quote=enclosing_quote,
            lvl=lvl,
            os_=os_,
            oe_=oe_,
        )
        return (sep_end, ext_end if ext_end > first_end else first_end)
    return None


def _has_non_challenge_param_after(s: str, sl: str, start_end: int, n: int) -> bool:
    """Return True if any `,`/`;`/BWS-separated non-challenge ``key=val`` param follows ``start_end``."""
    p = start_end
    match_sep = _OWS_SEP_LINE_RE.match
    match_key_eq = _AUTH_PARAM_KEY_EQ_LINE_RE.match
    while p < n:
        if s[p] not in (",", ";", " ", "\t"):
            return False
        m_sep = match_sep(s, p)
        if m_sep is None:
            return False
        sep_end = m_sep.end()
        if sep_end >= n:
            return False
        m = match_key_eq(s, sep_end)
        if m is None:
            return False
        val_pos = m.end()
        if val_pos >= n:
            return False
        val_end = _extend_param_value_span(s, val_pos, n)
        if val_end <= val_pos:
            val_end = _consume_empty_quoted_param(s, val_pos, n)
            if val_end <= val_pos:
                return False
        if sl[sep_end : m.end(1)] not in CHALLENGE_PARAM_NAMES:
            return True
        p = val_end
    return False


def _is_preceded_by_authorization_header(s_lower: str, scheme_start: int) -> bool:
    """Return True when ``scheme_start`` immediately follows an ``Authorization`` / ``Proxy-Authorization`` header (including obs-fold)."""
    win_start = max(0, scheme_start - 96)
    return _AUTH_HDR_RE.search(s_lower, win_start, scheme_start) is not None


def _is_preceded_by_authorization_header_raw(s: str, scheme_start: int) -> bool:
    """Control-tolerant O(1) check for ``Authorization:`` / ``Proxy-Authorization:`` before ``scheme_start``.

    Checks both the normal ANSI-stripped 160-char window and (when CSI sequences appear in the
    window) a CSI-prefix-stripped / final-preserved window so e.g. ``\\x1b[0Authorization:`` and
    ``Authorization: \\x1b[0Basic`` are recognized in strictly O(1) time.
    """
    win_start = max(0, scheme_start - 160)
    win = s[win_start:scheme_start]
    if _ANY_CTRL_ONLY_RE.search(win) is None:
        w_lo = win.lower()
        return _is_preceded_by_authorization_header(w_lo, len(w_lo))
    clean_win = _ANSI_HDR_STRIP_RE.sub("", win).lower()
    if _is_preceded_by_authorization_header(clean_win, len(clean_win)):
        return True
    if "\x1b[" in win or "\x9b" in win:
        pres_win = _ANSI_HDR_STRIP_RE.sub(
            "", _ANSI_HDR_PRESERVE_CSI_FINAL_RE.sub(r"\1", win)
        ).lower()
        if _is_preceded_by_authorization_header(pres_win, len(pres_win)):
            return True
    return False


def _strip_exempt_clean_spans_for_precheck(s: str, *, allow_clean_only: bool = False) -> str:
    """Mask literal ``[REDACTED]`` and control-free exempt prose/challenges outside controls."""
    work = s.replace(REDACTED, " ") if REDACTED in s else s
    sl_work = work.lower()
    if (
        "bearer" not in sl_work
        and "basic" not in sl_work
        and "token" not in sl_work
        and "hmac-sha256" not in sl_work
        and "digest" not in sl_work
        and "oauth" not in sl_work
    ):
        return work

    def _mask_region(
        region: str,
        check_prefix_quotes: str,
        *,
        require_nonzero_start: bool = False,
        require_nonend: bool = False,
        ctrl_on_first_line: bool = False,
    ) -> str:
        if _AUTH_CANDIDATE_RE.search(region) is None:
            return region

        prefix_has_quote_or_bs = bool(
            check_prefix_quotes
            and (
                '"' in check_prefix_quotes
                or "'" in check_prefix_quotes
                or "\\" in check_prefix_quotes
            )
        )
        prefix_tail_lower = check_prefix_quotes[-64:].lower() if check_prefix_quotes else ""
        region_lower = region.lower()
        has_auth_hdr = ("authorization" in region_lower) or ("authorization" in prefix_tail_lower)
        first_nl = len(region)
        if ctrl_on_first_line:
            nl_n = region.find("\n")
            nl_r = region.find("\r")
            if nl_n >= 0 and nl_r >= 0:
                first_nl = nl_n if nl_n < nl_r else nl_r
            elif nl_n >= 0:
                first_nl = nl_n
            elif nl_r >= 0:
                first_nl = nl_r
        region_has_bs = "\\" in region
        region_has_dq = '"' in region
        region_has_sq = "'" in region
        if (
            region_has_dq
            and not ctrl_on_first_line
            and not prefix_has_quote_or_bs
            and not region_has_bs
            and not region_has_sq
            and not has_auth_hdr
            and not require_nonzero_start
        ):
            dq_rx = (
                _EXEMPT_DQ_CHALLENGE_NONEND_RE
                if require_nonend
                else _EXEMPT_DQ_CHALLENGE_ANYEND_RE
            )
            def _fast_dq_repl(m_dq: re.Match[str]) -> str:
                if _has_non_challenge_param_after(region, region_lower, m_dq.end(), len(region)):
                    return m_dq.group(0)
                return " "
            fast_masked = dq_rx.sub(_fast_dq_repl, region)
            if '"' not in fast_masked:
                if _AUTH_CANDIDATE_RE.search(fast_masked) is None:
                    return fast_masked
                region = fast_masked
                region_lower = region.lower()
                region_has_dq = False
        last_pos = 0
        seen_bs = False
        dq_parity = 0
        sq_parity = 0

        def _repl(match: re.Match[str]) -> str:
            nonlocal last_pos, seen_bs, dq_parity, sq_parity
            m_start = match.start()
            if m_start > last_pos and (region_has_bs or region_has_dq or region_has_sq):
                seg = region[last_pos:m_start]
                if region_has_bs and not seen_bs and "\\" in seg:
                    seen_bs = True
                if region_has_dq:
                    dq_parity ^= seg.count('"') & 1
                if region_has_sq:
                    sq_parity ^= seg.count("'") & 1
                last_pos = m_start

            if require_nonzero_start and m_start == 0:
                return match.group(0)
            if require_nonend and (
                match.end() >= len(region)
                or region[match.end()] not in (" ", "\t", "\n", "\r", ",", ";", ")")
            ):
                return match.group(0)
            span_txt = match.group(0)
            if "=" in span_txt:
                # Never exempt Basic/Bearer param=... on the same line after an ANSI/control char
                # (prevents Authorization:\x1b[31m / Authoriz\x1b[31mation: precheck bypasses).
                if ctrl_on_first_line and m_start < first_nl:
                    return span_txt
                if prefix_has_quote_or_bs or seen_bs or dq_parity or sq_parity:
                    return span_txt
                if has_auth_hdr:
                    if _is_preceded_by_authorization_header(region_lower, m_start):
                        return span_txt
                    if (
                        prefix_tail_lower
                        and m_start < 32
                        and _is_preceded_by_authorization_header(
                            prefix_tail_lower + region_lower[:m_start],
                            len(prefix_tail_lower) + m_start,
                        )
                    ):
                        return span_txt
                eq_pos = span_txt.find("=")
                val_part = span_txt[eq_pos + 1 :]
                if not val_part.startswith(('"', "'")) and val_part.count(".") >= 2:
                    return span_txt
                if _has_non_challenge_param_after(region, region_lower, match.end(), len(region)):
                    return span_txt
                return " "
            parts = span_txt.split()
            if len(parts) == 2 and _is_auth_prose_word(parts[1]):
                return " "
            return span_txt

        return _EXEMPT_CLEAN_AUTH_RE.sub(_repl, region)

    m_first = _ANY_CTRL_ONLY_RE.search(work)
    if m_first is None:
        return _mask_region(work, "") if allow_clean_only else work
    first_ctrl = m_first.start()
    last_ctrl = _find_last_ctrl_index(work, first_ctrl)
    last_ctrl_end = (last_ctrl + 1) if last_ctrl >= 0 else len(work)

    head = work[:first_ctrl]
    mid = work[first_ctrl:last_ctrl_end]
    tail = work[last_ctrl_end:]
    new_head = _mask_region(head, "", require_nonend=True) if head else ""
    new_tail = (
        _mask_region(tail, work[:last_ctrl_end], require_nonzero_start=True, ctrl_on_first_line=True)
        if tail
        else ""
    )
    if new_head is head and new_tail is tail:
        return work
    return new_head + mid + new_tail


def _char_trigger_bits(s: str) -> int:
    tbl = _TRIGGER_BIT_BY_ORD
    m = 0
    for ch in set(s):
        code = ord(ch)
        if code < 128:
            m |= tbl[code]
    return m


def _trigger_mask_from_bits(m: int) -> int:
    mask = 0
    if (
        (m & _AUTH_BEARER_MASK) == _AUTH_BEARER_MASK
        or (m & _AUTH_BASIC_MASK) == _AUTH_BASIC_MASK
        or (m & _AUTH_TOKEN_MASK) == _AUTH_TOKEN_MASK
        or (m & _AUTH_HMAC_MASK) == _AUTH_HMAC_MASK
        or (m & _AUTH_DIGEST_MASK) == _AUTH_DIGEST_MASK
        or (m & _AUTH_OAUTH_MASK) == _AUTH_OAUTH_MASK
    ):
        mask |= 1
    if (m & _V1_BASE_MASK) == _V1_BASE_MASK and (m & (_V1_EQ_BIT | _V1_COLON_BIT)):
        mask |= 2
    if m & 1:
        for pmask in _PREFIX_TRIGGER_MASKS:
            if (m & pmask) == pmask:
                mask |= 4
                break
    if (m & _URL_USERINFO_MASK) == _URL_USERINFO_MASK:
        mask |= 8
    return mask


def _prestrip_trigger_mask(s: str) -> int:
    """Exact sound character-set bitmask before control stripping (masks exempt clean spans)."""
    cleaned = _strip_exempt_clean_spans_for_precheck(s)
    return _trigger_mask_from_bits(_char_trigger_bits(cleaned))


def _view_trigger_mask(s: str, s_lower: str | None = None) -> int:
    """Exact C-speed lowercase substring trigger mask for an already-stripped/decoded view."""
    sl = s.lower() if s_lower is None else s_lower
    mask = 0
    if (
        "bearer" in sl
        or "basic" in sl
        or "token" in sl
        or "hmac-sha256" in sl
        or "digest" in sl
        or "oauth" in sl
    ):
        mask |= 1
    if "v1" in sl and ("=" in sl or ":" in sl):
        mask |= 2
    if "_" in sl:
        for pref in CREDENTIAL_PREFIXES:
            if pref in sl:
                mask |= 4
                break
    if "://" in s and "@" in s:
        mask |= 8
    return mask


def _consume_non_delimiter_backslash_escape(s: str, pos: int, n: int) -> int:
    """Consume non-quote/non-JSON-control backslash escapes (e.g. ``\\/``, ``\\x20``, ``\\\\x20``)."""
    if pos >= n or s[pos] != "\\":
        return pos
    bs_end = pos + 1
    while bs_end < n and s[bs_end] == "\\":
        bs_end += 1
    if bs_end >= n:
        return pos
    k = bs_end - pos
    nxt = s[bs_end]
    if nxt == "/":
        return bs_end + 1
    if nxt in ('"', "'"):
        return pos
    if k == 1 and nxt in _JSON_CONTROL_ESCAPES:
        return pos
    if nxt in ("x", "X") and _is_n_hex_at(s, bs_end + 1, 2):
        cp = (_hex_value(s[bs_end + 1]) << 4) | _hex_value(s[bs_end + 2])
        if cp < 0x20 or cp == 0x7F or (cp < 0x80 and chr(cp) in _CREDENTIAL_DELIMITERS):
            return pos
        return bs_end + 3
    if nxt == "U":
        cp8 = _parse_8hex_unicode(s, bs_end + 1)
        if cp8 is not None:
            if cp8 < 0x20 or cp8 == 0x7F or (cp8 < 0x80 and chr(cp8) in _CREDENTIAL_DELIMITERS):
                return pos
            return bs_end + 9
    if nxt in ("u", "U"):
        if _is_n_hex_at(s, bs_end + 1, 4):
            cp4 = int(s[bs_end + 1 : bs_end + 5], 16)
            if cp4 < 0x20 or cp4 == 0x7F or (cp4 < 0x80 and chr(cp4) in _CREDENTIAL_DELIMITERS):
                return pos
            return bs_end + 5
        braced = _parse_braced_unicode(s, bs_end + 1)
        if braced is not None:
            close_brace, cp_b = braced
            if cp_b < 0x20 or cp_b == 0x7F or (cp_b < 0x80 and chr(cp_b) in _CREDENTIAL_DELIMITERS):
                return pos
            return close_brace + 1
    return pos


def _iter_substrings_sorted(s_lower: str, needles: tuple[str, ...]) -> list[tuple[int, int]]:
    """Return sorted ``(start, end)`` positions of any needle in ``s_lower`` via C-speed ``str.find``."""
    hits: list[tuple[int, int]] = []
    for needle in needles:
        if needle not in s_lower:
            continue
        nlen = len(needle)
        pos = s_lower.find(needle)
        while pos != -1:
            hits.append((pos, pos + nlen))
            pos = s_lower.find(needle, pos + 1)
    if len(hits) > 1:
        hits.sort()
    return hits


_AUTH_SCHEME_NEEDLES: tuple[str, ...] = (
    "bearer",
    "basic",
    "token",
    "hmac-sha256",
    "digest",
    "oauth",
)


_AUTH_SCHEME_WORD_SET: frozenset[str] = frozenset(_AUTH_SCHEME_NEEDLES)

# Genuine English articles/determiners immediately preceding lowercase `authorization:`:
# allowed to activate ONLY when immediately followed (after OWS) by a recognized auth scheme,
# while prepositions (`in`, `for`, `of`, `on`, `to`, `with`, `without`, etc.) activate normally
# so `Error in Authorization: ...` / `Failed for Authorization: ...` / `Request without Authorization: ...`
# always redact, and prose such as `The authorization: check passed for Basic realm="Paymos".`
# stays 100% Zero-FP in O(N).
_AUTH_ARTICLE_PREV_WORDS: frozenset[str] = frozenset(
    {
        "the",
        "a",
        "an",
        "this",
        "that",
        "your",
        "my",
        "our",
        "their",
    }
)


def _starts_with_known_auth_scheme(sl: str, pos: int, n: int) -> bool:
    for scheme in _AUTH_SCHEME_NEEDLES:
        end = pos + len(scheme)
        if end <= n and sl.startswith(scheme, pos):
            if end == n or not _is_ascii_alnum(ord(sl[end])):
                return True
    return False


class _AuthHeaderForwardTracker:
    """Strictly O(N) forward tracker identifying whether ``target_idx`` is inside an
    ``Authorization:`` / ``Proxy-Authorization:`` header value.

    Supports arbitrary-length whitespace (250+ / 1 MiB spaces), HTTP ``obs-fold``
    (``\\r\\n `` / ``\\n\\t``), standard log prefixes (``[ERROR]``, ``[WARN]``,
    ``Request failed:``, ISO timestamps, ``- ``, ``INFO:``, ``(upstream)``), multi-scheme
    comma continuations, structural ``{``/``[`` nesting AND active enclosing string-quote
    inheritance (guarding contractions and plural possessives like ``users'``) so literal
    ``]``/``}`` inside custom schemes (e.g. ``{"msg":"Authorization: CustomScheme a}b, Basic realm=SECRET99"}``)
    do not prematurely deactivate header tracking, prose-trigger rejection + RFC 9110
    unquoted bare-token shape bailout preventing prose false positives, exact outer JSON
    closing quote termination, and Zero-FP on ``WWW-Authenticate:``.
    """

    __slots__ = (
        "_s",
        "_sl",
        "_os",
        "_oe",
        "_lvl",
        "_len",
        "_pos",
        "_in_auth_value",
        "_json_value_quote",
        "_json_value_quote_lvl",
        "_json_value_quote_orig_len",
        "_jq_inherited_enclosing",
        "_awaiting_value_start",
        "_inner_quote_char",
        "_enclosing_quote",
        "_enclosing_quote_lvl",
        "_enclosing_quote_orig_len",
        "_brace_depth",
        "_bracket_depth",
        "_active_brace_depth",
        "_active_bracket_depth",
        "_word_start",
        "_prev_word",
        "_pending_auth_name",
        "_pending_article_lower",
        "_require_immediate_scheme",
        "_val_tok_start",
        "_val_tok_has_struct",
        "_val_bare_run",
        "_has_auth_word",
    )

    def __init__(
        self,
        s: str,
        s_lower: str,
        orig_starts: array | _IdentitySeq | _LazyOrigSlice | None = None,
        orig_ends: array | _IdentitySeq | _LazyOrigSlice | None = None,
        bs_level: array | _IdentitySeq | _LazyOrigSlice | None = None,
    ) -> None:
        self._s = s
        self._sl = s_lower
        self._os = orig_starts
        self._oe = orig_ends
        self._lvl = bs_level
        self._len = len(s)
        self._pos = 0
        self._in_auth_value = False
        self._json_value_quote = ""
        self._json_value_quote_lvl = 0
        self._json_value_quote_orig_len = 1
        self._jq_inherited_enclosing = False
        self._awaiting_value_start = False
        self._inner_quote_char = ""
        self._enclosing_quote = ""
        self._enclosing_quote_lvl = 0
        self._enclosing_quote_orig_len = 1
        self._brace_depth = 0
        self._bracket_depth = 0
        self._active_brace_depth = 0
        self._active_bracket_depth = 0
        self._word_start = -1
        self._prev_word = ""
        self._pending_auth_name = False
        self._pending_article_lower = False
        self._require_immediate_scheme = False
        self._val_tok_start = -1
        self._val_tok_has_struct = False
        self._val_bare_run = 0
        self._has_auth_word = "authorization" in s_lower

    @property
    def enclosing_json_quote(self) -> str:
        return self._json_value_quote if self._in_auth_value else ""

    def active_at(self, target_idx: int) -> bool:
        if not self._has_auth_word:
            return False
        s = self._s
        sl = self._sl
        os_ = self._os
        oe_ = self._oe
        lvl = self._lvl
        n = self._len
        limit = target_idx if target_idx < n else n
        pos = self._pos
        in_val = self._in_auth_value
        jq = self._json_value_quote
        jq_lvl = self._json_value_quote_lvl
        jq_olen = self._json_value_quote_orig_len
        jq_inherited = self._jq_inherited_enclosing
        awaiting = self._awaiting_value_start
        inner_q = self._inner_quote_char
        enc_q = self._enclosing_quote
        enc_lvl = self._enclosing_quote_lvl
        enc_olen = self._enclosing_quote_orig_len
        brace_d = self._brace_depth
        bracket_d = self._bracket_depth
        act_brace_d = self._active_brace_depth
        act_bracket_d = self._active_bracket_depth
        word_start = self._word_start
        prev_word = self._prev_word
        pending = self._pending_auth_name
        pending_art_low = self._pending_article_lower
        req_scheme = self._require_immediate_scheme
        v_tok_start = self._val_tok_start
        v_tok_struct = self._val_tok_has_struct
        v_bare_run = self._val_bare_run
        article_prev = _AUTH_ARTICLE_PREV_WORDS
        scheme_words = _AUTH_SCHEME_WORD_SET

        while pos < limit:
            c = s[pos]
            if in_val:
                if awaiting:
                    if c == " " or c == "\t":
                        pos += 1
                        continue
                    if c == "\r" or c == "\n":
                        is_raw_nl = os_ is None or oe_ is None or (oe_[pos] - os_[pos] == 1)
                        if is_raw_nl:
                            nxt = pos + 1
                            if c == "\r" and nxt < n and s[nxt] == "\n":
                                nxt += 1
                            if nxt < n and (s[nxt] == " " or s[nxt] == "\t"):
                                pos = nxt + 1
                                continue
                            in_val = False
                            jq = ""
                            jq_inherited = False
                            awaiting = False
                            req_scheme = False
                            inner_q = ""
                            enc_q = ""
                            prev_word = ""
                            v_tok_start = -1
                            v_tok_struct = False
                            v_bare_run = 0
                            pos = nxt
                            continue
                        pos += 1
                        continue
                    awaiting = False
                    if req_scheme:
                        req_scheme = False
                        if not _starts_with_known_auth_scheme(sl, pos, n):
                            in_val = False
                            jq = ""
                            jq_inherited = False
                            inner_q = ""
                            prev_word = ""
                            v_tok_start = -1
                            v_tok_struct = False
                            v_bare_run = 0
                            continue
                    if c == '"' or c == "'":
                        cur_lvl = 0 if lvl is None else lvl[pos]
                        cur_olen = 1 if (os_ is None or oe_ is None) else (oe_[pos] - os_[pos])
                        jq = c
                        jq_lvl = cur_lvl
                        jq_olen = cur_olen
                        jq_inherited = False
                        v_tok_start = -1
                        v_tok_struct = False
                        v_bare_run = 0
                        pos += 1
                        continue

                if jq:
                    if jq_lvl == 0 and jq_olen == 1 and c == "\\":
                        bs_start = pos
                        while pos < limit and s[pos] == "\\":
                            pos += 1
                        if ((pos - bs_start) & 1) == 1 and pos < limit:
                            if s[pos] in ('"', "'"):
                                v_tok_start = -1
                                v_tok_struct = False
                                v_bare_run = 0
                            pos += 1
                        continue
                    if c == jq:
                        cur_lvl = 0 if lvl is None else lvl[pos]
                        cur_olen = 1 if (os_ is None or oe_ is None) else (oe_[pos] - os_[pos])
                        matches_outer = (
                            (jq_lvl == 0 and jq_olen == 1 and cur_lvl == 0 and cur_olen == 1)
                            or (jq_lvl > 0 and cur_lvl == jq_lvl)
                            or (jq_lvl == 0 and jq_olen > 1 and cur_lvl == 0 and cur_olen == jq_olen)
                        )
                        if matches_outer:
                            in_val = False
                            jq = ""
                            jq_inherited = False
                            req_scheme = False
                            inner_q = ""
                            enc_q = ""
                            prev_word = ""
                            v_tok_start = -1
                            v_tok_struct = False
                            v_bare_run = 0
                            pos += 1
                            continue
                    if c == "\r" or c == "\n":
                        is_raw_nl = os_ is None or oe_ is None or (oe_[pos] - os_[pos] == 1)
                        if is_raw_nl:
                            in_val = False
                            jq = ""
                            jq_inherited = False
                            req_scheme = False
                            inner_q = ""
                            enc_q = ""
                            prev_word = ""
                            v_tok_start = -1
                            v_tok_struct = False
                            v_bare_run = 0
                            pos += 1
                            continue
                    # For Authorization: embedded inside an enclosing string (e.g. JSON log
                    # message), also enforce RFC 9110 bare-token shape bailout while keeping
                    # the enclosing quote open if we bail out to prose.
                    if jq_inherited:
                        if req_scheme:
                            if c == " " or c == "\t":
                                pos += 1
                                continue
                            req_scheme = False
                            if not _starts_with_known_auth_scheme(sl, pos, n):
                                in_val = False
                                enc_q = jq
                                enc_lvl = jq_lvl
                                enc_olen = jq_olen
                                jq = ""
                                jq_inherited = False
                                inner_q = ""
                                prev_word = ""
                                v_tok_start = -1
                                v_tok_struct = False
                                v_bare_run = 0
                                continue
                        if inner_q:
                            if c == inner_q:
                                inner_q = ""
                            pos += 1
                            continue
                        if c == " " or c == "\t":
                            if v_tok_start != -1:
                                if v_tok_struct:
                                    v_bare_run = 0
                                else:
                                    tlen = pos - v_tok_start
                                    if tlen <= 11 and sl[v_tok_start:pos] in scheme_words:
                                        v_bare_run = 0
                                    else:
                                        v_bare_run += 1
                                v_tok_start = -1
                                v_tok_struct = False
                            pos += 1
                            continue
                        if c == "," or c == ";":
                            v_tok_start = -1
                            v_tok_struct = False
                            v_bare_run = 0
                            pos += 1
                            continue
                        if c == "=":
                            v_bare_run = 0
                            if v_tok_start != -1:
                                v_tok_struct = True
                            pos += 1
                            continue
                        if c == '"' or c == "'":
                            inner_q = c
                            v_tok_start = -1
                            v_tok_struct = False
                            v_bare_run = 0
                            pos += 1
                            continue
                        if v_tok_start == -1:
                            if v_bare_run >= 2:
                                # Bail out to outer prose while preserving the enclosing quote!
                                in_val = False
                                enc_q = jq
                                enc_lvl = jq_lvl
                                enc_olen = jq_olen
                                jq = ""
                                jq_inherited = False
                                inner_q = ""
                                v_tok_start = -1
                                v_tok_struct = False
                                v_bare_run = 0
                                prev_word = ""
                                continue
                            v_tok_start = pos
                            v_tok_struct = False
                    pos += 1
                    continue

                # Unquoted header value: stay active across multi-scheme commas/params and HTTP obs-fold.
                if c == "\r" or c == "\n":
                    is_raw_nl = os_ is None or oe_ is None or (oe_[pos] - os_[pos] == 1)
                    if is_raw_nl:
                        if v_tok_start != -1:
                            if v_tok_struct:
                                v_bare_run = 0
                            else:
                                tlen = pos - v_tok_start
                                if tlen <= 11 and sl[v_tok_start:pos] in scheme_words:
                                    v_bare_run = 0
                                else:
                                    v_bare_run += 1
                            v_tok_start = -1
                            v_tok_struct = False
                        nxt = pos + 1
                        if c == "\r" and nxt < n and s[nxt] == "\n":
                            nxt += 1
                        if nxt < n and (s[nxt] == " " or s[nxt] == "\t"):
                            pos = nxt + 1
                            continue
                        in_val = False
                        inner_q = ""
                        enc_q = ""
                        prev_word = ""
                        v_tok_start = -1
                        v_tok_struct = False
                        v_bare_run = 0
                        pos = nxt
                        continue
                    pos += 1
                    continue

                if inner_q:
                    if c == "\\" and pos + 1 < limit:
                        pos += 2
                        continue
                    if c == inner_q:
                        inner_q = ""
                    pos += 1
                    continue

                if c == " " or c == "\t":
                    if v_tok_start != -1:
                        if v_tok_struct:
                            v_bare_run = 0
                        else:
                            tlen = pos - v_tok_start
                            if tlen <= 11 and sl[v_tok_start:pos] in scheme_words:
                                v_bare_run = 0
                            else:
                                v_bare_run += 1
                        v_tok_start = -1
                        v_tok_struct = False
                    pos += 1
                    continue

                if c == "," or c == ";":
                    v_tok_start = -1
                    v_tok_struct = False
                    v_bare_run = 0
                    pos += 1
                    continue

                if c == "=":
                    v_bare_run = 0
                    if v_tok_start != -1:
                        v_tok_struct = True
                    pos += 1
                    continue

                if c == '"' or c == "'":
                    inner_q = c
                    v_tok_start = -1
                    v_tok_struct = False
                    v_bare_run = 0
                    pos += 1
                    continue

                if c == "{":
                    brace_d += 1
                    if v_tok_start == -1:
                        v_tok_start = pos
                        v_tok_struct = False
                    pos += 1
                    continue
                if c == "}":
                    if brace_d > 0:
                        closing_enclosing = brace_d <= act_brace_d
                        brace_d -= 1
                        if closing_enclosing:
                            in_val = False
                            prev_word = ""
                            v_tok_start = -1
                            v_tok_struct = False
                            v_bare_run = 0
                            pos += 1
                            continue
                    if v_tok_start == -1:
                        v_tok_start = pos
                        v_tok_struct = False
                    pos += 1
                    continue
                if c == "[":
                    bracket_d += 1
                    if v_tok_start == -1:
                        v_tok_start = pos
                        v_tok_struct = False
                    pos += 1
                    continue
                if c == "]":
                    if bracket_d > 0:
                        closing_enclosing = bracket_d <= act_bracket_d
                        bracket_d -= 1
                        if closing_enclosing:
                            in_val = False
                            prev_word = ""
                            v_tok_start = -1
                            v_tok_struct = False
                            v_bare_run = 0
                            pos += 1
                            continue
                    if v_tok_start == -1:
                        v_tok_start = pos
                        v_tok_struct = False
                    pos += 1
                    continue

                # Start of a new bare token inside an unquoted Authorization value:
                # RFC 9110 shape bailout after 2 consecutive space-separated non-scheme bare tokens.
                if v_tok_start == -1:
                    if v_bare_run >= 2:
                        in_val = False
                        inner_q = ""
                        v_tok_start = -1
                        v_tok_struct = False
                        v_bare_run = 0
                        prev_word = ""
                        continue
                    v_tok_start = pos
                    v_tok_struct = False

                pos += 1
                continue

            # Not inside an Authorization value: scan cleanly tracking words, quotes, and nesting.
            code = ord(c)
            if _is_ascii_alnum(code) or c == "-" or c == "_":
                if word_start == -1:
                    word_start = pos
                pending = False
                pending_art_low = False
                pos += 1
                continue

            if word_start != -1:
                wlen = pos - word_start
                w_low = sl[word_start:pos]
                if (wlen == 13 and w_low == "authorization") or (
                    wlen == 19
                    and w_low in ("proxy-authorization", "proxy_authorization")
                ):
                    pending = True
                    pending_art_low = (
                        prev_word in article_prev
                        and wlen == 13
                        and s[word_start:pos] == "authorization"
                    )
                else:
                    pending = False
                    pending_art_low = False
                prev_word = w_low
                word_start = -1

            if c == "\\":
                bs_start = pos
                while pos < limit and s[pos] == "\\":
                    pos += 1
                if ((pos - bs_start) & 1) == 1 and pos < limit:
                    # Odd backslash escapes next char (e.g. \" inside enclosing quote or JSON)
                    esc_c = s[pos]
                    if esc_c not in ('"', "'"):
                        pending = False
                        pending_art_low = False
                    prev_word = ""
                    pos += 1
                continue

            if c == '"' or c == "'":
                cur_lvl = 0 if lvl is None else lvl[pos]
                cur_olen = 1 if (os_ is None or oe_ is None) else (oe_[pos] - os_[pos])
                if enc_q:
                    if c == enc_q and cur_lvl == enc_lvl and cur_olen == enc_olen:
                        enc_q = ""
                        enc_lvl = 0
                        enc_olen = 1
                else:
                    is_apostrophe = c == "'" and (
                        _is_english_contraction_at(s, pos)
                        or _is_english_plural_possessive_at(s, pos)
                    )
                    if not is_apostrophe:
                        enc_q = c
                        enc_lvl = cur_lvl
                        enc_olen = cur_olen
                # Preserve pending across quotes between header name and `:`.
                if not pending:
                    prev_word = ""
                pos += 1
                continue

            if not enc_q:
                if c == "{":
                    brace_d += 1
                elif c == "}" and brace_d > 0:
                    brace_d -= 1
                elif c == "[":
                    bracket_d += 1
                elif c == "]" and bracket_d > 0:
                    bracket_d -= 1

            if c == ":" or c == "=":
                if pending:
                    in_val = True
                    act_brace_d = brace_d
                    act_bracket_d = bracket_d
                    inner_q = ""
                    v_tok_start = -1
                    v_tok_struct = False
                    v_bare_run = 0
                    req_scheme = pending_art_low
                    if enc_q:
                        # Authorization: started inside an already-open string literal; inherit
                        # enclosing quote so literal `}` / `]` cannot close outer containers.
                        jq = enc_q
                        jq_lvl = enc_lvl
                        jq_olen = enc_olen
                        jq_inherited = True
                        awaiting = False
                    else:
                        jq = ""
                        jq_lvl = 0
                        jq_olen = 1
                        jq_inherited = False
                        awaiting = True
                    pending = False
                    pending_art_low = False
                prev_word = ""
            elif c == " " or c == "\t":
                # Preserve pending & prev_word across horizontal OWS.
                pass
            elif c == "\r" or c == "\n":
                is_raw_nl = os_ is None or oe_ is None or (oe_[pos] - os_[pos] == 1)
                if pending:
                    nxt = pos + 1
                    if c == "\r" and nxt < n and s[nxt] == "\n":
                        nxt += 1
                    if nxt < limit and s[nxt] in (" ", "\t"):
                        pos = nxt + 1
                        continue
                pending = False
                pending_art_low = False
                prev_word = ""
                if is_raw_nl:
                    enc_q = ""
                    enc_lvl = 0
                    enc_olen = 1
            else:
                pending = False
                pending_art_low = False
                prev_word = ""
            pos += 1

        # Finalize any pending immediate-scheme check or bare-token bailout at target_idx.
        if in_val and req_scheme:
            req_scheme = False
            if pos >= n or not _starts_with_known_auth_scheme(sl, pos, n):
                in_val = False
                if jq_inherited:
                    enc_q = jq
                    enc_lvl = jq_lvl
                    enc_olen = jq_olen
                jq = ""
                jq_inherited = False
        if in_val and (not jq or jq_inherited) and not inner_q and v_tok_start == -1 and v_bare_run >= 2:
            if pos < n and s[pos] not in (",", ";"):
                in_val = False
                if jq_inherited:
                    enc_q = jq
                    enc_lvl = jq_lvl
                    enc_olen = jq_olen
                jq = ""
                jq_inherited = False
                v_bare_run = 0

        self._pos = pos
        self._in_auth_value = in_val
        self._json_value_quote = jq
        self._json_value_quote_lvl = jq_lvl
        self._json_value_quote_orig_len = jq_olen
        self._jq_inherited_enclosing = jq_inherited
        self._awaiting_value_start = awaiting
        self._inner_quote_char = inner_q
        self._enclosing_quote = enc_q
        self._enclosing_quote_lvl = enc_lvl
        self._enclosing_quote_orig_len = enc_olen
        self._brace_depth = brace_d
        self._bracket_depth = bracket_d
        self._active_brace_depth = act_brace_d
        self._active_bracket_depth = act_bracket_d
        self._word_start = word_start
        self._prev_word = prev_word
        self._pending_auth_name = pending
        self._pending_article_lower = pending_art_low
        self._require_immediate_scheme = req_scheme
        self._val_tok_start = v_tok_start
        self._val_tok_has_struct = v_tok_struct
        self._val_bare_run = v_bare_run
        return in_val


def _has_active_auth_candidate(s: str, s_lower: str | None = None) -> bool:
    """Fast O(N) sound prefilter for auth schemes skipping prose stopwords, adjacent schemes, and challenges."""
    sl = s.lower() if s_lower is None else s_lower
    n = len(s)
    redacted_len = len(REDACTED)
    cached_run_start = -1
    cached_run_end = -1
    cached_core_end = -1
    cached_bad_basic_idx = -1
    match_fast_cred = _FAST_CRED_RUN_RE.match
    match_fast_basic_all = _FAST_BASIC_ALL_RE.match
    has_auth_hdr = "authorization" in sl
    auth_tracker = _AuthHeaderForwardTracker(s, sl) if has_auth_hdr else None
    next_eq = s.find("=")
    has_eq = next_eq != -1
    ext_cache: dict[int, int] = {}
    resolve_cache: dict[tuple[int, bool], tuple[int, int, int] | None] = {}

    for start_i, after_scheme in _iter_substrings_sorted(sl, _AUTH_SCHEME_NEEDLES):
        is_auth_hdr = auth_tracker is not None and auth_tracker.active_at(start_i)
        ws_start = after_scheme
        was_quoted_scheme = False
        if start_i > 0 and s[start_i - 1] in ('"', "'") and after_scheme < n:
            close_pos = -1
            if s[after_scheme] == s[start_i - 1]:
                close_pos = after_scheme + 1
            elif (
                s[after_scheme] == "\\"
                and after_scheme + 1 < n
                and s[after_scheme + 1] == s[start_i - 1]
            ):
                close_pos = after_scheme + 2
            if close_pos != -1 and close_pos < n and s[close_pos] in (" ", "\t"):
                ws_start = close_pos
                was_quoted_scheme = True
        ws_end = ws_start
        while ws_end < n and (s[ws_end] in _AUTH_SEPARATORS or s[ws_end] == ":"):
            ws_end += 1
        if ws_end == ws_start or ws_end >= n:
            continue
        treat_as_auth = is_auth_hdr or was_quoted_scheme
        ch = s[ws_end]
        quoted = ch in ('"', "'")
        tok_start = ws_end + 1 if quoted else ws_end
        if tok_start >= n:
            continue
        if (
            s[tok_start] in _AUTH_SCHEME_FIRST_CHARS
            and _is_adjacent_auth_scheme(s, tok_start, n)
        ):
            continue
        if s.startswith(REDACTED, tok_start):
            after_r = tok_start + redacted_len
            if after_r >= n or not _is_credential_body_char(s[after_r]):
                continue
            if s[after_r] == "." and (after_r + 1 >= n or not _is_credential_body_char(s[after_r + 1])):
                continue

        if quoted:
            tok_end = tok_start
            while tok_end < n:
                c = s[tok_end]
                code_c = ord(c)
                if code_c <= 0x1F or code_c == 0x7F or c == ch:
                    break
                if c == "\\" and tok_end + 1 < n and s[tok_end + 1] in ('"', "'", "\\", "/"):
                    tok_end += 2
                    continue
                tok_end += 1
            core_end = tok_end
        elif cached_run_start <= tok_start < cached_run_end:
            tok_end = cached_run_end
            core_end = cached_core_end
        else:
            tok_end = tok_start
            while tok_end < n:
                m_fast = match_fast_cred(s, tok_end)
                if m_fast is not None:
                    tok_end = m_fast.end()
                    continue
                c = s[tok_end]
                if _is_credential_body_char(c):
                    tok_end += 1
                elif c == "\\":
                    if (
                        tok_end > tok_start
                        and (tok_end - tok_start) <= _MAX_AUTH_PROSE_LEN
                        and _is_auth_prose_word(s[tok_start:tok_end])
                    ):
                        break
                    nxt_pos = _consume_non_delimiter_backslash_escape(s, tok_end, n)
                    if nxt_pos > tok_end:
                        tok_end = nxt_pos
                    else:
                        break
                else:
                    break
            core_end = tok_end
            if tok_end == n or not _is_credential_body_char(s[tok_end]):
                while core_end > tok_start and s[core_end - 1] == ".":
                    core_end -= 1
            cached_run_start = tok_start
            cached_run_end = tok_end
            cached_core_end = core_end
            cached_bad_basic_idx = tok_start

        tok_len = core_end - tok_start
        if tok_len <= 0:
            if is_auth_hdr and not quoted and s[tok_start] in (",", ";"):
                if _has_auth_header_param_list_item(s, tok_start, n):
                    return True
            elif quoted:
                after_q = -1
                if s[tok_start] == ch:
                    after_q = tok_start + 1
                else:
                    q_end = ext_cache.get(ws_end)
                    if q_end is None:
                        q_end = _extend_quoted_param_span(s, ws_end, n)
                        ext_cache[ws_end] = q_end
                    if q_end > ws_end + 1 and s[q_end - 1] == ch:
                        after_q = q_end
                if after_q != -1:
                    if treat_as_auth and _has_auth_header_param_list_item(
                        s,
                        after_q,
                        n,
                        allow_obs_fold=is_auth_hdr,
                        allow_bare_tokens=True,
                        is_auth_hdr=is_auth_hdr,
                    ):
                        return True
                    if not treat_as_auth and (
                        _has_non_challenge_param_after(s, sl, after_q, n)
                        or _find_non_header_trailing_comma_token(s, after_q, n) is not None
                    ):
                        return True
            continue
        if tok_len in (redacted_len, redacted_len + 1) and _is_redacted_placeholder_token(
            s[tok_start:core_end]
        ):
            continue

        scheme5 = sl[start_i : start_i + 5]
        if not quoted and has_eq and (
            treat_as_auth
            or scheme5 in ("hmac-", "token")
            or (scheme5 in ("basic", "beare") and tok_len <= _MAX_CHALLENGE_PARAM_LEN + 1)
        ):
            rkey = (core_end, treat_as_auth)
            if rkey in resolve_cache:
                resolved = resolve_cache[rkey]
            else:
                resolved = _resolve_auth_param_eq(
                    s, 0, core_end, n, allow_crlf=is_auth_hdr, allow_multi_eq=treat_as_auth
                )
                resolve_cache[rkey] = resolved
            if resolved is not None and resolved[0] <= tok_start:
                resolved = None
            if resolved is not None:
                p_end, _, val_pos = resolved
                p_len = p_end - tok_start
                is_challenge_name = (
                    scheme5 in ("basic", "beare")
                    and p_len <= _MAX_CHALLENGE_PARAM_LEN
                    and sl[tok_start:p_end] in CHALLENGE_PARAM_NAMES
                )
                if treat_as_auth or scheme5 in ("hmac-", "token"):
                    ext_end = ext_cache.get(val_pos)
                    if ext_end is None:
                        ext_end = _extend_param_value_span(s, val_pos, n)
                        ext_cache[val_pos] = ext_end
                    if ext_end > val_pos:
                        return True
                    empty_end = _consume_empty_quoted_param(s, val_pos, n)
                    if empty_end > val_pos and _has_auth_header_param_list_item(
                        s,
                        empty_end,
                        n,
                        allow_obs_fold=is_auth_hdr,
                        allow_bare_tokens=treat_as_auth,
                        is_auth_hdr=is_auth_hdr,
                    ):
                        return True
                elif is_challenge_name:
                    is_non_auth_json_key = _is_preceded_by_non_authenticate_json_key(sl, start_i)
                    if is_non_auth_json_key or (val_pos < n and s[val_pos] == "\\"):
                        ext_end = ext_cache.get(val_pos)
                        if ext_end is None:
                            ext_end = _extend_param_value_span(s, val_pos, n)
                            ext_cache[val_pos] = ext_end
                        if ext_end > val_pos:
                            return True
                    elif val_pos < n and s[val_pos] not in ('"', "'", "\\"):
                        ext_end = ext_cache.get(val_pos)
                        if ext_end is None:
                            ext_end = _extend_param_value_span(s, val_pos, n)
                            ext_cache[val_pos] = ext_end
                        if ext_end > val_pos:
                            if _is_strict_unquoted_challenge_value(s, val_pos, ext_end):
                                if _has_non_challenge_param_after(s, sl, ext_end, n):
                                    return True
                                continue
                            return True
                    elif val_pos < n and s[val_pos] in ('"', "'"):
                        q_end = _extend_quoted_param_span(s, val_pos, n)
                        if q_end <= val_pos:
                            q_end = _consume_empty_quoted_param(s, val_pos, n)
                        if q_end > val_pos and _has_non_challenge_param_after(s, sl, q_end, n):
                            return True
        if treat_as_auth:
            if tok_len > 0:
                return True
            param_scan_start = -1
            if not quoted:
                param_scan_start = core_end
            elif tok_end < n and s[tok_end] == ch:
                param_scan_start = tok_end + 1
            else:
                q_end = ext_cache.get(ws_end)
                if q_end is None:
                    q_end = _extend_quoted_param_span(s, ws_end, n)
                    ext_cache[ws_end] = q_end
                if q_end > ws_end + 1 and s[q_end - 1] == ch:
                    param_scan_start = q_end
            if param_scan_start != -1 and _has_auth_header_param_list_item(
                s,
                param_scan_start,
                n,
                allow_obs_fold=is_auth_hdr,
                allow_bare_tokens=True,
                is_auth_hdr=is_auth_hdr,
            ):
                return True
        if quoted and not treat_as_auth:
            after_q2 = tok_end + 1 if (tok_end < n and s[tok_end] == ch) else -1
            if after_q2 == -1:
                q_end2 = ext_cache.get(ws_end)
                if q_end2 is None:
                    q_end2 = _extend_quoted_param_span(s, ws_end, n)
                    ext_cache[ws_end] = q_end2
                if q_end2 > ws_end + 1 and s[q_end2 - 1] == ch:
                    after_q2 = q_end2
            if after_q2 != -1 and (
                _has_non_challenge_param_after(s, sl, after_q2, n)
                or _find_non_header_trailing_comma_token(s, after_q2, n) is not None
            ):
                return True
        elif not quoted and not treat_as_auth and _has_non_challenge_param_after(s, sl, core_end, n):
            return True
        if tok_len <= _MAX_AUTH_PROSE_LEN:
            tok_short = s[tok_start:core_end]
            if _is_auth_prose_word(tok_short) or _is_redacted_placeholder_token(tok_short):
                continue
        if scheme5 == "basic":
            if not quoted and not treat_as_auth and has_eq:
                if next_eq != -1 and next_eq < tok_start:
                    next_eq = s.find("=", tok_start)
                eq_lim = min(core_end, tok_start + _MAX_CHALLENGE_PARAM_LEN + 1)
                if (
                    tok_start < next_eq < eq_lim
                    and next_eq + 1 < core_end
                    and s[next_eq + 1] != "="
                    and sl[tok_start:next_eq] in CHALLENGE_PARAM_NAMES
                    and not _is_preceded_by_non_authenticate_json_key(sl, start_i)
                    and _is_strict_unquoted_challenge_value(s, next_eq + 1, core_end)
                ):
                    if _has_non_challenge_param_after(s, sl, core_end, n):
                        return True
                    continue
            if not quoted:
                if cached_bad_basic_idx < tok_start:
                    cached_bad_basic_idx = tok_start
                if cached_bad_basic_idx < core_end:
                    m_b = match_fast_basic_all(s, cached_bad_basic_idx, core_end)
                    if m_b is not None:
                        cached_bad_basic_idx = m_b.end()
                b_end = cached_bad_basic_idx
                if b_end < core_end and s[b_end] == "%" and not _is_valid_percent_at(s, b_end):
                    continue
                b_len = b_end - tok_start
                if b_len < 4:
                    continue
                if b_len <= _MAX_AUTH_PROSE_LEN:
                    if not _looks_like_basic_token(s[tok_start:b_end]):
                        continue
            else:
                if not _looks_like_bearer_token(s[tok_start:core_end]):
                    continue
        elif scheme5 == "hmac-":
            if tok_len < 6 and ":" not in s[tok_start:core_end]:
                continue
        else:
            if not quoted and not treat_as_auth and has_eq and scheme5 == "beare":
                if next_eq != -1 and next_eq < tok_start:
                    next_eq = s.find("=", tok_start)
                eq_lim = min(core_end, tok_start + _MAX_CHALLENGE_PARAM_LEN + 1)
                if (
                    tok_start < next_eq < eq_lim
                    and next_eq + 1 < core_end
                    and s[next_eq + 1] != "="
                    and sl[tok_start:next_eq] in CHALLENGE_PARAM_NAMES
                    and not _is_preceded_by_non_authenticate_json_key(sl, start_i)
                    and _is_strict_unquoted_challenge_value(s, next_eq + 1, core_end)
                ):
                    if _has_non_challenge_param_after(s, sl, core_end, n):
                        return True
                    continue
            if tok_len < 4:
                continue
            if tok_len <= _MAX_AUTH_PROSE_LEN and not _looks_like_bearer_token(s[tok_start:core_end]):
                continue
        return True
    return False


def _has_stripped_candidate(
    s: str,
    explicit_matcher: _AhoCorasickMatcher | None,
    check_builtin: bool,
) -> bool:
    if explicit_matcher is not None and explicit_matcher.has_match(s):
        return True
    if not check_builtin:
        return False
    sl = s.lower()
    tmask = _view_trigger_mask(s, sl)
    if tmask == 0:
        return False
    if tmask & 4:
        return True
    if tmask & 8:
        return True
    if (tmask & 2) and _V1_CANDIDATE_RE.search(s) is not None:
        return True
    if (tmask & 1) and _has_active_auth_candidate(s, sl):
        return True
    return False


def _build_base_decode_views(
    text: str,
    *,
    enforce_ctrl_budget: bool = False,
    only_builtin: bool = True,
) -> tuple[list[_MappedView], bool, int]:
    """Run Phase 1 bounded escape decoding (passes 0..MAX_DECODE_PASSES).

    Returns ``(views, cap_or_depth_exceeded, common_unchanged_suffix_len)``.
    """
    length = len(text)
    initial = _MappedView(
        text,
        _IdentitySeq(length, 0),
        _IdentitySeq(length, 1),
        _IdentitySeq(length, 2),
        0,
    )
    views: list[_MappedView] = [initial]
    if "\\" not in text and "%" not in text:
        return views, False, length

    seen_texts: set[str] = {text}
    current = initial
    common_suf = length
    base_ctrl_decode_chars = 0
    for step in range(1, MAX_DECODE_PASSES + 1):
        if not _has_decodable_escape(current.text):
            break
        if (
            enforce_ctrl_budget
            and base_ctrl_decode_chars + len(current.text) > MAX_DERIVED_VIEW_CHARS
            and _ANY_CTRL_ONLY_RE.search(current.text) is not None
            and (
                not only_builtin
                or _prestrip_trigger_mask(current.text) != 0
                or _could_strip_form_escape(current.text)
            )
        ):
            return views, True, 0
        nxt, changed, unchanged_suf = _decode_one_mapped_pass_with_bounds(current)
        if not changed or nxt.text == current.text:
            break
        if enforce_ctrl_budget and _ANY_CTRL_ONLY_RE.search(nxt.text) is not None:
            base_ctrl_decode_chars += len(nxt.text)
        if len(views) >= MAX_TOTAL_VIEWS:
            return views, True, 0
        if unchanged_suf < common_suf:
            common_suf = unchanged_suf
        if nxt.text in seen_texts:
            break
        seen_texts.add(nxt.text)
        views.append(nxt)
        current = nxt
        if step == MAX_DECODE_PASSES and _has_decodable_escape(current.text):
            probe, probe_changed = _decode_one_mapped_pass(current)
            if probe_changed and probe.text != current.text:
                return views, True, 0

    if common_suf < 256:
        common_suf = 0
    return views, False, common_suf


def decode_escaped_variants(text: str) -> tuple[str, ...]:
    """Return bounded multi-pass escape-decoded text variants (raw + up to 6 passes)."""
    if not isinstance(text, str) or not text:
        return ()
    views, _, _ = _build_base_decode_views(text)
    return tuple(v.text for v in views)


# ---------------------------------------------------------------------------
# O(N) Aho-Corasick explicit secret matcher
# ---------------------------------------------------------------------------


class _AhoCorasickMatcher:
    """Linear-time multi-pattern matcher for expanded explicit caller secrets."""

    __slots__ = (
        "_next",
        "_fail",
        "_max_len",
        "_exact_end",
        "_fast_re",
        "max_pattern_len",
        "_has_digit",
        "_has_lower_m",
    )

    def __init__(self, patterns: Sequence[str]) -> None:
        self._next: list[dict[str, int]] = [{}]
        self._fail: list[int] = [0]
        self._max_len: list[int] = [0]
        self._exact_end: list[bool] = [False]
        self.max_pattern_len: int = 0
        self._has_digit: bool = False
        self._has_lower_m: bool = False
        non_empty: list[str] = []

        for pattern in patterns:
            if not pattern:
                continue
            if len(pattern) > self.max_pattern_len:
                self.max_pattern_len = len(pattern)
            non_empty.append(pattern)
            state = 0
            for ch in pattern:
                if "0" <= ch <= "9":
                    self._has_digit = True
                elif ch == "m":
                    self._has_lower_m = True
                nxt = self._next[state].get(ch)
                if nxt is None:
                    nxt = len(self._next)
                    self._next[state][ch] = nxt
                    self._next.append({})
                    self._fail.append(0)
                    self._max_len.append(0)
                    self._exact_end.append(False)
                state = nxt
            if len(pattern) > self._max_len[state]:
                self._max_len[state] = len(pattern)
            self._exact_end[state] = True

        if 1 <= len(non_empty) <= 64:
            self._fast_re: re.Pattern[str] | None = re.compile(
                "|".join(re.escape(p) for p in sorted(non_empty, key=len, reverse=True))
            )
        else:
            self._fast_re = None

        queue: deque[int] = deque()
        for child in self._next[0].values():
            self._fail[child] = 0
            queue.append(child)

        while queue:
            current = queue.popleft()
            cur_fail = self._fail[current]
            for ch, child in self._next[current].items():
                f = cur_fail
                while f != 0 and ch not in self._next[f]:
                    f = self._fail[f]
                fail_target = self._next[f].get(ch, 0)
                self._fail[child] = fail_target
                if self._max_len[fail_target] > self._max_len[child]:
                    self._max_len[child] = self._max_len[fail_target]
                queue.append(child)

    def has_match(self, s: str) -> bool:
        if len(self._next) <= 1 or not s:
            return False
        if self._fast_re is not None:
            return self._fast_re.search(s) is not None
        next_table = self._next
        fail_table = self._fail
        max_len_table = self._max_len
        state = 0
        for ch in s:
            while state != 0 and ch not in next_table[state]:
                state = fail_table[state]
            state = next_table[state].get(ch, 0)
            if max_len_table[state] > 0:
                return True
        return False

    def collect_spans(self, view: _MappedView | _LazyStripView, out_spans: list[tuple[int, int]]) -> None:
        if len(self._next) <= 1:
            return
        s = view.text
        if self._fast_re is not None and self._fast_re.search(s) is None:
            return
        os_ = view.orig_starts
        oe_ = view.orig_ends
        next_table = self._next
        fail_table = self._fail
        max_len_table = self._max_len
        state = 0
        for i, ch in enumerate(s):
            while state != 0 and ch not in next_table[state]:
                state = fail_table[state]
            state = next_table[state].get(ch, 0)
            match_len = max_len_table[state]
            if match_len > 0:
                start_idx = i - match_len + 1
                out_spans.append((os_[start_idx], oe_[i]))


def _expand_explicit_secrets(secrets: Sequence[str]) -> list[str]:
    variants: set[str] = set()

    def _add(candidate: str | None) -> None:
        if not candidate or len(candidate) < MIN_EXPLICIT_SECRET_LENGTH:
            return
        if not candidate.strip():
            return
        if candidate.upper() in _REDACTED_UPPER:
            return
        variants.add(candidate)

    def _expand_one(base: str) -> None:
        if len(base) < MIN_EXPLICIT_SECRET_LENGTH or not base.strip() or base.upper() in _REDACTED_UPPER:
            return
        _add(base)
        if not contains_lone_surrogate(base):
            try:
                json_utf8 = json.dumps(base, ensure_ascii=False)[1:-1]
                _add(json_utf8)
                if "/" in json_utf8:
                    _add(json_utf8.replace("/", "\\/"))
            except (TypeError, ValueError):
                pass
            try:
                json_ascii = json.dumps(base, ensure_ascii=True)[1:-1]
                _add(json_ascii)
            except (TypeError, ValueError):
                pass
            try:
                pct = quote(base, safe="")
                _add(pct)
                _add(pct.lower())
                _add(quote(pct, safe=""))
            except UnicodeEncodeError:
                pass
        if "/" in base:
            _add(base.replace("/", "\\/"))

    def _expand_with_trim(candidate: str) -> None:
        _expand_one(candidate)
        trimmed = candidate.strip()
        if trimmed != candidate:
            _expand_one(trimmed)

    for item in secrets:
        if not isinstance(item, str) or not item:
            continue
        _expand_with_trim(item)
        if "\r" in item or "\n" in item:
            lf = item.replace("\r\n", "\n").replace("\r", "\n")
            if lf != item:
                _expand_with_trim(lf)
            crlf = lf.replace("\n", "\r\n")
            if crlf != item and crlf != lf:
                _expand_with_trim(crlf)
            cr = lf.replace("\n", "\r")
            if cr != item and cr != lf:
                _expand_with_trim(cr)
            _expand_with_trim(lf.replace("\n", " "))
            _expand_with_trim(lf.replace("\n", "  "))
            scrubbed_lf = scrub_control_chars(lf)
            if scrubbed_lf != lf:
                _expand_with_trim(scrubbed_lf)
        if contains_control_char(item) or contains_lone_surrogate(item):
            scrubbed = scrub_control_chars(item)
            if scrubbed and scrubbed != item:
                _expand_with_trim(scrubbed)

    return list(variants)


# ---------------------------------------------------------------------------
# Linear-time span scanners (executed uniformly over EVERY mapped view)
# ---------------------------------------------------------------------------


def _has_left_boundary(
    s: str,
    os_: array,
    oe_: array,
    i: int,
    *,
    allow_underscore: bool = True,
) -> bool:
    if i == 0:
        return True
    if os_[i] > oe_[i - 1]:
        return True
    prev_code = ord(s[i - 1])
    if _is_ascii_alnum(prev_code):
        return False
    if not allow_underscore and prev_code == 0x5F:
        return False
    return True


def _is_credential_body_char(ch: str) -> bool:
    code = ord(ch)
    if code <= 0x20 or code >= 0x7F:
        return False
    return ch not in _CREDENTIAL_DELIMITERS


def _is_basic_token_char(code: int) -> bool:
    return _is_ascii_alnum(code) or code in (0x2B, 0x2F, 0x3D, 0x3A, 0x2D, 0x5F)


def _is_redacted_placeholder_token(token: str) -> bool:
    return token == REDACTED or token == f"{REDACTED}."


def _is_auth_prose_word(token: str) -> bool:
    if not token or not token.isascii() or not token.isalpha():
        return False
    if token.islower() or token.istitle() or token.isupper():
        return token.lower() in _AUTH_PROSE_STOPWORDS
    return False


def _looks_like_bearer_token(token: str) -> bool:
    if len(token) < 4 or _is_redacted_placeholder_token(token) or _is_auth_prose_word(token):
        return False
    if len(token) >= 6:
        return True
    return any(not _is_ascii_lower(ord(ch)) for ch in token)


_BASIC_TOKEN_ALL_RE = re.compile(r"[A-Za-z0-9+/=:\-_]+\Z", re.ASCII)


def _looks_like_basic_token(token: str) -> bool:
    if len(token) < 4 or _is_redacted_placeholder_token(token) or _is_auth_prose_word(token):
        return False
    if len(token) >= 8:
        return _BASIC_TOKEN_ALL_RE.match(token) is not None
    has_upper = False
    has_lower = False
    has_special = False
    for ch in token:
        code = ord(ch)
        if _is_ascii_upper(code):
            has_upper = True
        elif _is_ascii_lower(code):
            has_lower = True
        elif _is_ascii_digit(code) or code in (0x2B, 0x2F, 0x3D, 0x3A, 0x2D, 0x5F):
            has_special = True
        else:
            return False
    return (has_upper and has_lower) or has_special


def _match_auth_scheme_at(s: str, offset: int) -> tuple[str, int] | None:
    if offset + 5 > len(s):
        return None
    c0 = s[offset]
    c1 = s[offset + 1]
    if c0 in ("b", "B"):
        if c1 in ("e", "E") and _starts_with_ascii_ci(s, offset, "bearer"):
            return ("bearer", 6)
        if c1 in ("a", "A") and _starts_with_ascii_ci(s, offset, "basic"):
            return ("basic", 5)
        return None
    if c0 in ("t", "T"):
        if c1 in ("o", "O") and _starts_with_ascii_ci(s, offset, "token"):
            return ("token", 5)
        return None
    if c0 in ("h", "H"):
        if c1 in ("m", "M") and _starts_with_ascii_ci(s, offset, "hmac-sha256"):
            return ("hmac", 11)
        return None
    if c0 in ("d", "D"):
        if c1 in ("i", "I") and _starts_with_ascii_ci(s, offset, "digest"):
            return ("digest", 6)
        return None
    if c0 in ("o", "O"):
        if c1 in ("a", "A") and _starts_with_ascii_ci(s, offset, "oauth"):
            return ("oauth", 5)
        return None
    return None


def _is_adjacent_auth_scheme(s: str, pos: int, length: int) -> bool:
    matched = _match_auth_scheme_at(s, pos)
    if matched is None:
        return False
    after = pos + matched[1]
    if after >= length:
        return True
    ch = s[after]
    return ch in _AUTH_SEPARATORS or ch == ":" or not _is_credential_body_char(ch)


def _escaped_backslash_level(odd_k: int) -> int:
    v = odd_k + 1
    tz = 0
    while (v & 1) == 0:
        v >>= 1
        tz += 1
    return tz


def _is_english_contraction_at(s: str, idx: int) -> bool:
    n = len(s)
    if idx <= 0 or idx + 1 >= n or s[idx] != "'" or not _is_ascii_alpha(ord(s[idx - 1])):
        return False
    if _is_adjacent_auth_scheme(s, idx + 1, n):
        return False
    word_start = idx - 1
    while word_start > 0 and _is_ascii_alpha(ord(s[word_start - 1])):
        word_start -= 1
    word_len = idx - word_start

    if word_len == 1 and s[word_start] in ("o", "O"):
        if word_start == 0 or not _is_ascii_alnum(ord(s[word_start - 1])):
            if idx + 6 <= n and (idx + 6 == n or not _is_ascii_alnum(ord(s[idx + 6]))):
                tail = s[idx + 1 : idx + 6]
                if tail == "clock" or (s[word_start] == "O" and tail == "CLOCK"):
                    return True
        return False

    if word_len == 1 and s[word_start] in ("I", "i"):
        if word_start == 0 or not _is_ascii_alnum(ord(s[word_start - 1])):
            upper_prefix = s[word_start] == "I"
            c1 = s[idx + 1]
            if idx + 2 >= n or not _is_ascii_alnum(ord(s[idx + 2])):
                if c1 in ("m", "d") or (upper_prefix and c1 in ("M", "D")):
                    return True
            if idx + 3 <= n and (idx + 3 == n or not _is_ascii_alnum(ord(s[idx + 3]))):
                t2 = s[idx + 1 : idx + 3]
                if t2 in ("ve", "ll") or (upper_prefix and t2 in ("VE", "LL")):
                    return True
        return False

    if word_len < 2:
        return False

    prev_all_upper = s[word_start:idx].isupper()
    c1 = s[idx + 1]
    if idx + 2 >= n or not _is_ascii_alnum(ord(s[idx + 2])):
        if c1 in ("s", "t", "m", "d"):
            return True
        if prev_all_upper and c1 in ("S", "T", "M", "D"):
            return True
        return False
    if idx + 3 <= n and (idx + 3 == n or not _is_ascii_alnum(ord(s[idx + 3]))):
        t2 = s[idx + 1 : idx + 3]
        if t2 in ("re", "ve", "ll"):
            return True
        if prev_all_upper and t2 in ("RE", "VE", "LL"):
            return True
    return False


def _is_english_plural_possessive_at(s: str, idx: int) -> bool:
    return (
        idx >= 2
        and s[idx] == "'"
        and s[idx - 1] in ("s", "S")
        and _is_ascii_alpha(ord(s[idx - 2]))
        and (idx + 1 >= len(s) or not _is_ascii_alnum(ord(s[idx + 1])))
    )


_QUOTE_TRACKER_STEP_RE = re.compile(r'["\'\\\n\r]', re.ASCII)
_RAW_DQ_CHALLENGE_VAL_RE = re.compile(r'[\x20\x21\x23-\x5a\x5e-\x7a\x7c\x7e]{1,127}"', re.ASCII)
_RAW_SQ_CHALLENGE_VAL_RE = re.compile(r"[\x20-\x26\x28-\x5a\x5e-\x7a\x7c\x7e]{1,127}'", re.ASCII)


class _QuoteTracker:
    """Scoped O(N) quote-nesting stack keyed by (quote_char, kind, level)."""

    __slots__ = ("_s", "_os", "_oe", "_lvl", "_is_identity", "_fast_dq_only", "_has_nl", "_pos", "_stack")

    def __init__(self, view: _MappedView) -> None:
        s = view.text
        self._s = s
        self._os = view.orig_starts
        self._oe = view.orig_ends
        self._lvl = view.bs_level
        self._is_identity = isinstance(view.orig_starts, _IdentitySeq)
        self._fast_dq_only = self._is_identity and ("\\" not in s) and ("'" not in s)
        self._has_nl = ("\n" in s) or ("\r" in s)
        self._pos = 0
        self._stack: list[tuple[str, int, int]] = []

    def is_open(self, q: str, kind: int, level: int) -> bool:
        for fq, fkind, flvl in self._stack:
            if fq == q and fkind == kind and flvl == level:
                return True
        return False

    def _toggle(self, q: str, kind: int, level: int) -> None:
        for idx in range(len(self._stack) - 1, -1, -1):
            fq, fkind, flvl = self._stack[idx]
            if fq == q and fkind == kind and flvl == level:
                del self._stack[idx:]
                return
        self._stack.append((q, kind, level))

    def advance_to(self, target: int) -> None:
        s = self._s
        n = len(s)
        limit = target if target < n else n
        pos = self._pos
        if pos >= limit:
            return
        if self._fast_dq_only:
            if self._has_nl:
                nl = s.rfind("\n", pos, limit)
                cr = s.rfind("\r", pos, limit)
                last_brk = nl if nl >= cr else cr
                if last_brk >= 0:
                    self._stack.clear()
                    pos = last_brk + 1
            if s.count('"', pos, limit) & 1:
                if self._stack:
                    self._stack.clear()
                else:
                    self._stack.append(('"', _QUOTE_RAW, 0))
            self._pos = limit
            return
        os_ = self._os
        oe_ = self._oe
        lvl = self._lvl
        is_ident = self._is_identity
        search_step = _QUOTE_TRACKER_STEP_RE.search
        while pos < limit:
            m = search_step(s, pos, limit)
            if m is None:
                pos = limit
                break
            idx = m.start()
            ch = s[idx]
            if ch in ("\n", "\r"):
                if is_ident or oe_[idx] - os_[idx] == 1:
                    self._stack.clear()
                pos = idx + 1
                continue
            if ch == "\\":
                bs_start = idx
                pos = idx + 1
                while pos < limit and s[pos] == "\\":
                    pos += 1
                k = pos - bs_start
                if (k & 1) == 1 and pos < limit:
                    esc_ch = s[pos]
                    if esc_ch in ('"', "'"):
                        esc_lvl = _escaped_backslash_level(k)
                        if esc_ch == "'" and _is_english_contraction_at(s, pos):
                            pos += 1
                            continue
                        if (
                            esc_ch == "'"
                            and not self.is_open("'", _QUOTE_ESCAPED, esc_lvl)
                            and _is_english_plural_possessive_at(s, pos)
                        ):
                            pos += 1
                            continue
                        self._toggle(esc_ch, _QUOTE_ESCAPED, esc_lvl)
                    pos += 1
                continue
            dl = 0 if is_ident else lvl[idx]
            kind = _QUOTE_DECODED if dl > 0 else _QUOTE_RAW
            if ch == "'" and _is_english_contraction_at(s, idx):
                pos = idx + 1
                continue
            if (
                ch == "'"
                and not self.is_open("'", kind, dl)
                and _is_english_plural_possessive_at(s, idx)
            ):
                pos = idx + 1
                continue
            self._toggle(ch, kind, dl)
            pos = idx + 1
        self._pos = pos


def _is_strict_unquoted_challenge_value(s: str, start_idx: int, end_idx: int) -> bool:
    length = end_idx - start_idx
    if length <= 0 or length > _MAX_UNQUOTED_CHALLENGE_VAL_LEN:
        return False
    dots = 0
    for k in range(start_idx, end_idx):
        ch = s[k]
        if ch == ".":
            dots += 1
            if dots >= 2:
                return False
        elif not _is_ascii_alnum(ord(ch)) and ch not in _RFC9110_UNQUOTED_TCHAR_EXTRA:
            return False
    return True


def _is_rfc9110_challenge_param_at(
    view: _MappedView,
    raw_qt: _QuoteTracker,
    view_qt: _QuoteTracker,
    tok_start: int,
    core_end: int,
    *,
    scheme_start: int = -1,
    s_lower: str | None = None,
    hdr_clean: str | None = None,
    param_end: int = -1,
    eq_pos: int = -1,
    val_pos: int = -1,
) -> bool:
    s = view.text
    lvl = view.bs_level
    n = len(s)

    ctx_s = hdr_clean if hdr_clean is not None else (s_lower if s_lower is not None else s.lower())
    ctx_pos = len(ctx_s) if hdr_clean is not None else scheme_start

    if eq_pos >= 0:
        p_end = param_end if param_end >= 0 else eq_pos
        if p_end <= tok_start or (p_end - tok_start) > _MAX_CHALLENGE_PARAM_LEN:
            return False
        if eq_pos + 1 < n and s[eq_pos + 1] == "=":
            return False
        p_name_lo = (
            s_lower[tok_start:p_end]
            if s_lower is not None
            else s[tok_start:p_end].lower()
        )
        if p_name_lo not in CHALLENGE_PARAM_NAMES:
            return False
        vp = val_pos if val_pos >= 0 else (eq_pos + 1)
    else:
        limit = min(core_end, tok_start + _MAX_CHALLENGE_PARAM_LEN + 1)
        eq_idx = s.find("=", tok_start, limit)
        if eq_idx <= tok_start:
            return False
        if eq_idx + 1 < n and s[eq_idx + 1] == "=":
            return False
        p_name_lo = (
            s_lower[tok_start:eq_idx]
            if s_lower is not None
            else s[tok_start:eq_idx].lower()
        )
        if p_name_lo not in CHALLENGE_PARAM_NAMES:
            return False
        if eq_idx + 1 < core_end:
            if ctx_pos >= 0 and _is_preceded_by_non_authenticate_json_key(ctx_s, ctx_pos):
                return False
            return _is_strict_unquoted_challenge_value(s, eq_idx + 1, core_end)
        vp = core_end

    if vp >= n:
        return False

    ch = s[vp]
    q = ""
    esc_lvl = 0
    dec_lvl = 0
    val_start = 0

    if ch == "\\":
        bs_end = vp
        while bs_end < n and s[bs_end] == "\\":
            bs_end += 1
        run_k = bs_end - vp
        if (run_k & 1) == 1 and bs_end < n and s[bs_end] in ('"', "'"):
            q = s[bs_end]
            esc_lvl = _escaped_backslash_level(run_k)
            val_start = bs_end + 1
        else:
            return False
    elif ch in ('"', "'"):
        q = ch
        if lvl[vp] > 0:
            dec_lvl = lvl[vp]
            val_start = vp + 1
        else:
            if raw_qt.is_open(q, _QUOTE_RAW, 0) or view_qt.is_open(q, _QUOTE_RAW, 0):
                return False
            val_start = vp + 1
    else:
        # Unquoted value after BWS '=' BWS (e.g. WWW-Authenticate: Basic realm = Paymos)
        if ctx_pos >= 0 and _is_preceded_by_non_authenticate_json_key(ctx_s, ctx_pos):
            return False
        u_end = vp
        u_lim = min(n, vp + _MAX_UNQUOTED_CHALLENGE_VAL_LEN + 1)
        while u_end < u_lim and _is_credential_body_char(s[u_end]):
            u_end += 1
        if u_end <= vp or (u_end < n and _is_credential_body_char(s[u_end])):
            return False
        return _is_strict_unquoted_challenge_value(s, vp, u_end)

    # JSON-escaped / JSON-value challenge params (esc_lvl > 0, dec_lvl > 0, or inside a JSON
    # "key":"..." string field) are exempt ONLY when the immediately preceding key/header on the
    # same field is WWW-Authenticate or Proxy-Authenticate (never across JSON keys).
    if ctx_pos >= 0:
        if (
            esc_lvl > 0
            or dec_lvl > 0
            or _is_preceded_by_non_authenticate_json_key(ctx_s, ctx_pos)
            or (
                q == "'"
                and (raw_qt.is_open('"', _QUOTE_RAW, 0) or view_qt.is_open('"', _QUOTE_RAW, 0))
            )
        ):
            if not _is_preceded_by_authenticate_on_same_field(ctx_s, ctx_pos):
                return False

    if esc_lvl > 0 and view_qt.is_open(q, _QUOTE_ESCAPED, esc_lvl):
        return False
    if dec_lvl > 0 and view_qt.is_open(q, _QUOTE_DECODED, dec_lvl):
        return False
    if val_start >= n or s[val_start] in _CHALLENGE_VALUE_BAD_START:
        return False

    if esc_lvl == 0 and dec_lvl == 0:
        m_raw = (_RAW_DQ_CHALLENGE_VAL_RE if q == '"' else _RAW_SQ_CHALLENGE_VAL_RE).match(
            s, val_start
        )
        if m_raw is not None:
            close_idx = m_raw.end() - 1
            if isinstance(lvl, _IdentitySeq) or lvl[close_idx] == 0:
                after_raw = m_raw.end()
                return _is_challenge_after_close_ok(s, after_raw, n)

    scan_limit = min(n, val_start + _MAX_CHALLENGE_VALUE_LEN)
    found_close = -1
    after_close = -1
    p = val_start

    while p < scan_limit:
        c = s[p]
        code = ord(c)
        if code <= 0x1F or code >= 0x7F or c in ("{", "}", "[", "]"):
            return False
        if esc_lvl > 0:
            if c == q:
                return False
            if c == "\\":
                bs_end = p
                while bs_end < n and s[bs_end] == "\\":
                    bs_end += 1
                run_k = bs_end - p
                if bs_end < n and s[bs_end] == q:
                    if (run_k & 1) == 0:
                        return False
                    c_lvl = _escaped_backslash_level(run_k)
                    if c_lvl == esc_lvl:
                        found_close = p
                        after_close = bs_end + 1
                        break
                    if c_lvl < esc_lvl:
                        return False
                    p = bs_end + 1
                    continue
                p = bs_end + (1 if ((run_k & 1) == 1 and bs_end < n) else 0)
                continue
        elif dec_lvl > 0:
            if c == q:
                if lvl[p] == dec_lvl:
                    found_close = p
                    after_close = p + 1
                    break
                if lvl[p] < dec_lvl:
                    return False
        else:
            if c == "\\":
                if p + 1 < n:
                    p += 2
                    continue
                return False
            if c == q and lvl[p] == 0:
                found_close = p
                after_close = p + 1
                break
        p += 1

    if found_close <= val_start:
        return False
    if not _is_challenge_after_close_ok(s, after_close, n):
        if not ((esc_lvl > 0 or dec_lvl > 0) and after_close < n and s[after_close] == "\\"):
            return False
    return True


def _collect_auth_scheme_spans(
    raw_view: _MappedView,
    view: _MappedView | _LazyStripView,
    out_spans: list[tuple[int, int]],
    s_lower: str | None = None,
) -> None:
    s = view.text
    sl = s.lower() if s_lower is None else s_lower
    os_ = view.orig_starts
    oe_ = view.orig_ends
    lvl = view.bs_level
    n = len(s)

    raw_qt: _QuoteTracker | None = None
    view_qt: _QuoteTracker | None = None
    raw_idx = 0
    raw_len = len(raw_view.text)
    raw_os = raw_view.orig_starts

    cached_run_start = -1
    cached_run_end = -1
    cached_core_end = -1
    cached_bad_basic_idx = -1
    min_pos = 0
    match_fast_cred = _FAST_CRED_RUN_RE.match
    match_fast_basic_all = _FAST_BASIC_ALL_RE.match
    is_ident_os = isinstance(os_, _IdentitySeq)
    has_auth_hdr = "authorization" in sl
    auth_tracker = _AuthHeaderForwardTracker(s, sl, os_, oe_, lvl) if has_auth_hdr else None
    next_eq = s.find("=")
    has_eq = next_eq != -1
    ext_cache: dict[int, int] = {}
    param_list_cache: dict[int, int] = {}
    resolve_cache: dict[tuple[int, bool], tuple[int, int, int] | None] = {}
    decoded_q_unclosed_wm: dict[tuple[str, int], int] = {}
    cached_nl_pos = -1

    def _find_decoded_quoted_close(
        q_open: int,
        q_ch: str,
        q_lv: int,
    ) -> int:
        """O(N) amortized search for matching closing quote at ``q_lv`` without crossing newlines or outer quotes."""
        nonlocal cached_nl_pos
        wm_key = (q_ch, q_lv)
        if q_open < decoded_q_unclosed_wm.get(wm_key, -1):
            return -1
        start_pos = q_open + 1
        if cached_nl_pos < start_pos:
            nr = s.find("\r", start_pos)
            nn = s.find("\n", start_pos)
            if nr == -1:
                cached_nl_pos = n if nn == -1 else nn
            elif nn == -1:
                cached_nl_pos = nr
            else:
                cached_nl_pos = nr if nr < nn else nn
        line_end = cached_nl_pos
        pos = start_pos
        while pos < line_end:
            q = s.find(q_ch, pos, line_end)
            if q == -1:
                decoded_q_unclosed_wm[wm_key] = line_end
                return -1
            ql = lvl[q]
            if ql < q_lv:
                if ql == 0 and q > start_pos and s[q - 1] == "\\":
                    bs = q - 1
                    while bs > start_pos and s[bs - 1] == "\\":
                        bs -= 1
                    if ((q - bs) & 1) == 1:
                        pos = q + 1
                        continue
                decoded_q_unclosed_wm[wm_key] = q
                return -1
            if ql == q_lv:
                return q + 1
            pos = q + 1
        decoded_q_unclosed_wm[wm_key] = line_end
        return -1

    if (
        view is raw_view
        and is_ident_os
        and not has_auth_hdr
        and '"' in s
        and "\\" not in s
        and "'" not in s
    ):
        scrubbed_q = _EXEMPT_DQ_CHALLENGE_ANYEND_RE.sub(" ", s)
        if '"' not in scrubbed_q and _AUTH_CANDIDATE_RE.search(scrubbed_q) is None:
            return

    for i, after_scheme in _iter_substrings_sorted(sl, _AUTH_SCHEME_NEEDLES):
        if i < min_pos:
            continue
        if is_ident_os:
            if i > 0 and _is_ascii_alnum(ord(s[i - 1])):
                continue
        elif not _has_left_boundary(s, os_, oe_, i, allow_underscore=False):
            continue
        is_auth_hdr = auth_tracker is not None and auth_tracker.active_at(i)
        enclosing_q = auth_tracker.enclosing_json_quote if is_auth_hdr and auth_tracker is not None else ""
        ws_start = after_scheme
        was_quoted_scheme = False
        if i > 0 and s[i - 1] in ('"', "'") and after_scheme < n:
            close_pos = -1
            if s[after_scheme] == s[i - 1]:
                close_pos = after_scheme + 1
            elif (
                s[after_scheme] == "\\"
                and after_scheme + 1 < n
                and s[after_scheme + 1] == s[i - 1]
            ):
                close_pos = after_scheme + 2
            if close_pos != -1 and close_pos < n and s[close_pos] in (" ", "\t"):
                ws_start = close_pos
                was_quoted_scheme = True
        ws_end = ws_start
        while ws_end < n and (s[ws_end] in _AUTH_SEPARATORS or s[ws_end] == ":"):
            ws_end += 1
        if ws_end == ws_start or ws_end >= n:
            continue
        treat_as_auth = is_auth_hdr or was_quoted_scheme
        scheme_word = sl[i:after_scheme]
        scheme = "hmac" if scheme_word == "hmac-sha256" else scheme_word

        quoted = False
        quote_char = ""
        quote_lvl = 0
        quote_is_escaped = False
        quote_orig_len = 0
        if s[ws_end] in ('"', "'"):
            q_lvl = lvl[ws_end]
            q_orig_len = oe_[ws_end] - os_[ws_end]
            if q_lvl == 0 and q_orig_len == 1 and enclosing_q == s[ws_end]:
                # Closing raw outer JSON quote immediately after scheme (e.g. {"Authorization": "Basic"})
                continue
            if q_lvl == 0:
                quoted = True
                quote_char = s[ws_end]
                quote_lvl = 0
                quote_orig_len = q_orig_len
            else:
                if view_qt is None:
                    view_qt = _QuoteTracker(view)
                view_qt.advance_to(ws_end)
                if not view_qt.is_open(s[ws_end], _QUOTE_DECODED, q_lvl):
                    quoted = True
                    quote_char = s[ws_end]
                    quote_lvl = q_lvl
                    quote_orig_len = q_orig_len
        elif s[ws_end] == "\\" and ws_end + 1 < n:
            bs_e = ws_end
            while bs_e < n and s[bs_e] == "\\":
                bs_e += 1
            rk = bs_e - ws_end
            if (rk & 1) == 1 and bs_e < n and s[bs_e] in ('"', "'"):
                quoted = True
                quote_char = s[bs_e]
                quote_lvl = _escaped_backslash_level(rk)
                quote_is_escaped = True
                quote_orig_len = bs_e + 1 - ws_end
        inner_start = (ws_end + quote_orig_len if quote_is_escaped else ws_end + 1) if quoted else ws_end
        if inner_start >= n:
            continue

        if s[inner_start] in _AUTH_SCHEME_FIRST_CHARS and _is_adjacent_auth_scheme(s, inner_start, n):
            continue

        quoted_closed_end = -1
        if quoted:
            if quote_is_escaped:
                q_end_esc = _extend_quoted_param_span(s, ws_end, n)
                if q_end_esc > inner_start:
                    if (
                        q_end_esc >= inner_start + quote_orig_len
                        and s[q_end_esc - 1] == quote_char
                        and s[q_end_esc - quote_orig_len : q_end_esc - 1] == "\\" * (quote_orig_len - 1)
                    ):
                        quoted_closed_end = q_end_esc
                        core_end = q_end_esc - quote_orig_len
                        tok_end = core_end
                    else:
                        tok_end = q_end_esc
                        core_end = q_end_esc
                else:
                    empty_esc_end = _consume_empty_quoted_param(s, ws_end, n)
                    if empty_esc_end > ws_end:
                        tok_end = inner_start
                        core_end = inner_start
                        quoted_closed_end = empty_esc_end
                    else:
                        tok_end = inner_start
                        core_end = inner_start
            else:
                tok_end = inner_start
                while tok_end < n:
                    ch_q = s[tok_end]
                    code_q = ord(ch_q)
                    if code_q <= 0x1F or code_q == 0x7F:
                        break
                    if ch_q == quote_char:
                        cur_lv = lvl[tok_end]
                        cur_olen = oe_[tok_end] - os_[tok_end]
                        is_raw_unesc = cur_lv == 0 and cur_olen == 1
                        if (
                            is_raw_unesc
                            or (quote_lvl > 0 and cur_lv == quote_lvl)
                            or (quote_lvl == 0 and quote_orig_len > 1 and cur_lv == 0 and cur_olen == quote_orig_len)
                        ):
                            if not (quote_lvl > 0 and is_raw_unesc and enclosing_q == quote_char):
                                quoted_closed_end = tok_end + 1
                            break
                        tok_end += 1
                        continue
                    if (
                        enclosing_q
                        and ch_q == enclosing_q
                        and lvl[tok_end] == 0
                        and (oe_[tok_end] - os_[tok_end]) == 1
                    ):
                        break
                    if ch_q == "\\" and tok_end + 1 < n and s[tok_end + 1] in ('"', "'", "\\", "/"):
                        tok_end += 2
                        continue
                    tok_end += 1
                core_end = tok_end
        elif cached_run_start <= inner_start < cached_run_end:
            tok_end = cached_run_end
            core_end = cached_core_end
        else:
            tok_end = inner_start
            while tok_end < n:
                m_fast = match_fast_cred(s, tok_end)
                if m_fast is not None:
                    tok_end = m_fast.end()
                    if tok_end >= n or s[tok_end] not in ("\\", "%", "["):
                        break
                    continue
                if s.startswith(REDACTED, tok_end):
                    tok_end += len(REDACTED)
                elif _is_credential_body_char(s[tok_end]):
                    tok_end += 1
                elif s[tok_end] == "\\":
                    if tok_end > inner_start and _is_auth_prose_word(s[inner_start:tok_end]):
                        break
                    nxt_bs = _consume_non_delimiter_backslash_escape(s, tok_end, n)
                    if nxt_bs > tok_end:
                        tok_end = nxt_bs
                    else:
                        break
                else:
                    break
            core_end = tok_end
            if core_end > inner_start and s[core_end - 1] == "." and (
                tok_end == n or not _is_credential_body_char(s[tok_end])
            ):
                while core_end > inner_start and s[core_end - 1] == ".":
                    core_end -= 1
            cached_run_start = inner_start
            cached_run_end = tok_end
            cached_core_end = core_end
            cached_bad_basic_idx = inner_start

        if core_end > inner_start:
            tok_len = core_end - inner_start
            resolved_eq: tuple[int, int, int] | None = None
            is_challenge_name = False
            if (
                not quoted
                and has_eq
                and (
                    treat_as_auth
                    or scheme in ("hmac", "token", "digest", "oauth")
                    or (scheme in ("basic", "bearer") and tok_len <= _MAX_CHALLENGE_PARAM_LEN + 1)
                )
            ):
                rkey = (core_end, treat_as_auth)
                if rkey in resolve_cache:
                    resolved_eq = resolve_cache[rkey]
                else:
                    resolved_eq = _resolve_auth_param_eq(
                        s, 0, core_end, n, allow_crlf=is_auth_hdr, allow_multi_eq=treat_as_auth
                    )
                    resolve_cache[rkey] = resolved_eq
                if resolved_eq is not None and resolved_eq[0] <= inner_start:
                    resolved_eq = None
                if resolved_eq is not None:
                    p_end_eq = resolved_eq[0]
                    is_challenge_name = (
                        scheme in ("basic", "bearer", "digest", "oauth")
                        and (p_end_eq - inner_start) <= _MAX_CHALLENGE_PARAM_LEN
                        and sl[inner_start:p_end_eq] in CHALLENGE_PARAM_NAMES
                    )

            if not quoted and not treat_as_auth and scheme in ("basic", "bearer", "digest", "oauth"):
                if resolved_eq is not None and is_challenge_name:
                    is_non_auth_json_key = _is_preceded_by_non_authenticate_json_key(sl, i)
                    p_end_eq, eq_pos_eq, val_pos_eq = resolved_eq
                    if view is raw_view:
                        if view_qt is None:
                            view_qt = _QuoteTracker(view)
                            raw_qt = view_qt
                        view_qt.advance_to(i)
                        if (
                            is_ident_os
                            and not is_non_auth_json_key
                            and val_pos_eq < n
                            and s[val_pos_eq] in ('"', "'")
                        ):
                            q_c = s[val_pos_eq]
                            if not view_qt.is_open(q_c, _QUOTE_RAW, 0) and not (
                                q_c == "'"
                                and view_qt.is_open('"', _QUOTE_RAW, 0)
                                and not _is_preceded_by_authenticate_on_same_field(sl, i)
                            ):
                                v_st = val_pos_eq + 1
                                if v_st < n and s[v_st] not in _CHALLENGE_VALUE_BAD_START:
                                    m_raw = (
                                        _RAW_DQ_CHALLENGE_VAL_RE
                                        if q_c == '"'
                                        else _RAW_SQ_CHALLENGE_VAL_RE
                                    ).match(s, v_st)
                                    if m_raw is not None:
                                        aft = m_raw.end()
                                        if _is_challenge_after_close_ok(s, aft, n):
                                            for st_p, en_p in _scan_non_header_trailing_params(
                                                s, sl, aft, n
                                            ):
                                                out_spans.append((os_[st_p], oe_[en_p - 1]))
                                                if en_p > min_pos:
                                                    min_pos = en_p
                                            continue
                    else:
                        if raw_qt is None:
                            raw_qt = _QuoteTracker(raw_view)
                        if view_qt is None:
                            view_qt = _QuoteTracker(view)
                        orig_pos = os_[i]
                        if isinstance(raw_os, _IdentitySeq):
                            raw_idx = orig_pos if orig_pos < raw_len else raw_len
                        else:
                            while raw_idx < raw_len and raw_os[raw_idx] < orig_pos:
                                raw_idx += 1
                        raw_qt.advance_to(raw_idx)
                        view_qt.advance_to(i)
                    assert raw_qt is not None and view_qt is not None
                    if _is_rfc9110_challenge_param_at(
                        view,
                        raw_qt,
                        view_qt,
                        inner_start,
                        core_end,
                        scheme_start=i,
                        s_lower=sl,
                        param_end=p_end_eq,
                        eq_pos=eq_pos_eq,
                        val_pos=val_pos_eq,
                    ):
                        aft_chal = _extend_param_value_span(s, val_pos_eq, n)
                        if aft_chal <= val_pos_eq:
                            aft_chal = _consume_empty_quoted_param(s, val_pos_eq, n)
                        if aft_chal > val_pos_eq:
                            for st_p, en_p in _scan_non_header_trailing_params(s, sl, aft_chal, n):
                                out_spans.append((os_[st_p], oe_[en_p - 1]))
                                if en_p > min_pos:
                                    min_pos = en_p
                        continue
                    # Empty-quoted non-header challenge param (e.g. Basic realm="", id="SECRET99")
                    empty_chal_end = _consume_empty_quoted_param(s, val_pos_eq, n)
                    if empty_chal_end > val_pos_eq:
                        trailing_hits = _scan_non_header_trailing_params(s, sl, empty_chal_end, n)
                        if trailing_hits:
                            for st_p, en_p in trailing_hits:
                                out_spans.append((os_[st_p], oe_[en_p - 1]))
                                if en_p > min_pos:
                                    min_pos = en_p
                            continue
                elif has_eq:
                    if next_eq != -1 and next_eq < inner_start:
                        next_eq = s.find("=", inner_start)
                    eq_lim = min(core_end, inner_start + _MAX_CHALLENGE_PARAM_LEN + 1)
                    if (
                        inner_start < next_eq < eq_lim
                        and next_eq + 1 < core_end
                        and s[next_eq + 1] != "="
                        and sl[inner_start:next_eq] in CHALLENGE_PARAM_NAMES
                        and not _is_preceded_by_non_authenticate_json_key(sl, i)
                        and _is_strict_unquoted_challenge_value(s, next_eq + 1, core_end)
                    ):
                        for st_p, en_p in _scan_non_header_trailing_params(s, sl, core_end, n):
                            out_spans.append((os_[st_p], oe_[en_p - 1]))
                            if en_p > min_pos:
                                min_pos = en_p
                        continue

            span_end_idx = core_end
            ext_end = core_end
            if resolved_eq is not None and (
                treat_as_auth or is_challenge_name or scheme in ("hmac", "token", "digest", "oauth")
            ):
                val_pos_eq = resolved_eq[2]
                if val_pos_eq < n:
                    cached_ext = ext_cache.get(val_pos_eq)
                    if cached_ext is None:
                        cached_ext = _extend_param_value_span(s, val_pos_eq, n)
                        ext_cache[val_pos_eq] = cached_ext
                    if cached_ext > val_pos_eq:
                        ext_end = cached_ext
                    elif treat_as_auth or scheme in ("hmac", "token", "digest", "oauth"):
                        empty_end = _consume_empty_quoted_param(s, val_pos_eq, n)
                        if empty_end > val_pos_eq:
                            ext_end = empty_end
            if treat_as_auth:
                param_scan_start = -1
                if not quoted:
                    param_scan_start = ext_end
                elif quoted_closed_end != -1:
                    param_scan_start = quoted_closed_end
                elif (
                    not quote_is_escaped
                    and tok_end < n
                    and s[tok_end] == quote_char
                    and (quote_lvl == 0 or lvl[tok_end] == quote_lvl or lvl[tok_end] == 0)
                    and not (quote_lvl > 0 and lvl[tok_end] == 0 and enclosing_q == quote_char)
                ):
                    param_scan_start = tok_end + 1
                elif not quote_is_escaped and quote_lvl == 0:
                    q_end = ext_cache.get(ws_end)
                    if q_end is None:
                        q_end = _extend_quoted_param_span(s, ws_end, n)
                        ext_cache[ws_end] = q_end
                    if q_end > ws_end + 1 and s[q_end - 1] == quote_char:
                        param_scan_start = q_end
                elif not quote_is_escaped:
                    param_scan_start = _find_decoded_quoted_close(ws_end, quote_char, quote_lvl)
                if param_scan_start != -1:
                    list_end = param_list_cache.get(param_scan_start)
                    if list_end is None:
                        list_end = _extend_auth_header_param_list(
                            s,
                            param_scan_start,
                            n,
                            allow_obs_fold=is_auth_hdr,
                            allow_bare_tokens=True,
                            is_auth_hdr=is_auth_hdr,
                            enclosing_quote=enclosing_q,
                            lvl=lvl,
                            os_=os_,
                            oe_=oe_,
                        )
                        param_list_cache[param_scan_start] = list_end
                    if list_end > param_scan_start:
                        ext_end = list_end
            elif not quoted and scheme in ("hmac", "token", "digest", "oauth") and (
                resolved_eq is not None or (has_eq and "=" in s[inner_start:core_end])
            ):
                list_end = _extend_auth_header_param_list(
                    s,
                    ext_end,
                    n,
                    allow_obs_fold=False,
                    allow_bare_tokens=False,
                    is_auth_hdr=False,
                )
                if list_end > ext_end:
                    ext_end = list_end
            if ext_end > core_end:
                span_end_idx = ext_end
                should_redact = True
            elif is_auth_hdr and not _is_redacted_placeholder_token(s[inner_start:core_end]):
                # Under Authorization:/Proxy-Authorization:, redact any non-placeholder token
                # (including short tokens like Basic "ok" or Basic ok and embedded-space quoted tokens).
                span_end_idx = core_end
                should_redact = True
            elif scheme == "basic":
                if not quoted:
                    if cached_bad_basic_idx < inner_start:
                        cached_bad_basic_idx = inner_start
                    if cached_bad_basic_idx < core_end:
                        m_b = match_fast_basic_all(s, cached_bad_basic_idx, core_end)
                        if m_b is not None:
                            cached_bad_basic_idx = m_b.end()
                    basic_end = cached_bad_basic_idx
                    if basic_end < core_end:
                        if s[basic_end] == "%" and not _is_valid_percent_at(s, basic_end):
                            continue
                        span_end_idx = basic_end
                    should_redact = _looks_like_basic_token(s[inner_start:span_end_idx])
                else:
                    # Quoted Basic token: evaluate full quoted interior (catches embedded spaces
                    # such as Basic "ok SECRET2", Basic "aaaaaaa SECRET2", Basic "dXNlcjpwYXNz SECRET2").
                    span_end_idx = core_end
                    should_redact = _looks_like_bearer_token(s[inner_start:core_end])
                if should_redact:
                    after_b = quoted_closed_end if (quoted and quoted_closed_end != -1) else span_end_idx
                    if after_b < n and s[after_b] in (",", ";", " ", "\t"):
                        m_sep_b = _OWS_SEP_LINE_RE.match(s, after_b)
                        if m_sep_b is not None and (
                            "," in s[after_b : m_sep_b.end()]
                            or ";" in s[after_b : m_sep_b.end()]
                        ):
                            list_end = _extend_auth_header_param_list(
                                s,
                                after_b,
                                n,
                                allow_obs_fold=False,
                                allow_bare_tokens=True,
                                is_auth_hdr=False,
                                enclosing_quote=enclosing_q,
                                lvl=lvl,
                                os_=os_,
                                oe_=oe_,
                            )
                            if list_end > after_b:
                                span_end_idx = list_end
            elif scheme == "hmac":
                token = s[inner_start:core_end]
                should_redact = (
                    not _is_redacted_placeholder_token(token)
                    and not _is_auth_prose_word(token)
                    and (":" in token or len(token) >= 6)
                )
            elif scheme in ("digest", "oauth"):
                should_redact = False
            else:
                should_redact = _looks_like_bearer_token(s[inner_start:core_end])
                if should_redact:
                    after_tok_bt = quoted_closed_end if (quoted and quoted_closed_end != -1) else span_end_idx
                    if after_tok_bt < n and s[after_tok_bt] in (",", ";", " ", "\t"):
                        m_sep_b = _OWS_SEP_LINE_RE.match(s, after_tok_bt)
                        if m_sep_b is not None and (
                            "," in s[after_tok_bt : m_sep_b.end()]
                            or ";" in s[after_tok_bt : m_sep_b.end()]
                        ):
                            list_end = _extend_auth_header_param_list(
                                s,
                                after_tok_bt,
                                n,
                                allow_obs_fold=False,
                                allow_bare_tokens=True,
                                is_auth_hdr=False,
                                enclosing_quote=enclosing_q,
                                lvl=lvl,
                                os_=os_,
                                oe_=oe_,
                            )
                            if list_end > after_tok_bt:
                                span_end_idx = list_end

            if not should_redact and not treat_as_auth:
                # Unprefixed short/quoted first token followed by , / ; / space + non-challenge param
                # or comma/semicolon-chained secret token (e.g. Basic "ok", "SECRET2").
                after_tok = quoted_closed_end if (quoted and quoted_closed_end != -1) else core_end
                if after_tok < n and s[after_tok] in (",", ";", " ", "\t"):
                    trailing_hits = _scan_non_header_trailing_params(s, sl, after_tok, n)
                    if trailing_hits:
                        for st_p, en_p in trailing_hits:
                            out_spans.append((os_[st_p], oe_[en_p - 1]))
                            if en_p > min_pos:
                                min_pos = en_p
                        continue
                    if quoted and scheme in ("basic", "bearer", "token"):
                        comma_hit = _find_non_header_trailing_comma_token(
                            s,
                            after_tok,
                            n,
                            enclosing_quote=enclosing_q,
                            lvl=lvl,
                            os_=os_,
                            oe_=oe_,
                        )
                        if comma_hit is not None:
                            st_c, en_c = comma_hit
                            out_spans.append((os_[st_c], oe_[en_c - 1]))
                            if en_c > min_pos:
                                min_pos = en_c
                            continue

            if should_redact:
                redact_start_idx = ws_end if (quote_is_escaped and is_auth_hdr) else inner_start
                redact_end_idx = (
                    quoted_closed_end
                    if (
                        quote_is_escaped
                        and is_auth_hdr
                        and span_end_idx == core_end
                        and quoted_closed_end != -1
                    )
                    else span_end_idx
                )
                out_spans.append((os_[redact_start_idx], oe_[redact_end_idx - 1]))
                if (
                    quoted
                    and span_end_idx == core_end
                    and quoted_closed_end != -1
                ):
                    min_pos = quoted_closed_end
                else:
                    min_pos = redact_end_idx
        elif is_auth_hdr and not quoted and s[inner_start] in (",", ";"):
            list_end = param_list_cache.get(inner_start)
            if list_end is None:
                list_end = _extend_auth_header_param_list(
                    s,
                    inner_start,
                    n,
                    allow_obs_fold=True,
                    allow_bare_tokens=True,
                    is_auth_hdr=True,
                    enclosing_quote=enclosing_q,
                    lvl=lvl,
                    os_=os_,
                    oe_=oe_,
                )
                param_list_cache[inner_start] = list_end
            if list_end > inner_start:
                out_spans.append((os_[inner_start], oe_[list_end - 1]))
                min_pos = list_end
        elif quoted:
            after_empty = -1
            if quoted_closed_end != -1:
                after_empty = quoted_closed_end
            elif (
                s[inner_start] == quote_char
                and (quote_lvl == 0 or lvl[inner_start] == quote_lvl or lvl[inner_start] == 0)
            ):
                after_empty = inner_start + 1
            elif quote_lvl == 0:
                q_end = ext_cache.get(ws_end)
                if q_end is None:
                    q_end = _extend_quoted_param_span(s, ws_end, n)
                    ext_cache[ws_end] = q_end
                if q_end > ws_end + 1 and s[q_end - 1] == quote_char:
                    after_empty = q_end
            else:
                after_empty = _find_decoded_quoted_close(ws_end, quote_char, quote_lvl)
            if after_empty != -1:
                if treat_as_auth:
                    list_end = param_list_cache.get(after_empty)
                    if list_end is None:
                        list_end = _extend_auth_header_param_list(
                            s,
                            after_empty,
                            n,
                            allow_obs_fold=is_auth_hdr,
                            allow_bare_tokens=True,
                            is_auth_hdr=is_auth_hdr,
                            enclosing_quote=enclosing_q,
                            lvl=lvl,
                            os_=os_,
                            oe_=oe_,
                        )
                        param_list_cache[after_empty] = list_end
                    if list_end > after_empty:
                        out_spans.append((os_[ws_end], oe_[list_end - 1]))
                        min_pos = list_end
                elif after_empty < n and s[after_empty] in (",", ";", " ", "\t"):
                    trailing_hits = _scan_non_header_trailing_params(s, sl, after_empty, n)
                    if trailing_hits:
                        for st_p, en_p in trailing_hits:
                            out_spans.append((os_[st_p], oe_[en_p - 1]))
                            if en_p > min_pos:
                                min_pos = en_p
                    elif scheme in ("basic", "bearer", "token"):
                        comma_hit = _find_non_header_trailing_comma_token(
                            s,
                            after_empty,
                            n,
                            enclosing_quote=enclosing_q,
                            lvl=lvl,
                            os_=os_,
                            oe_=oe_,
                        )
                        if comma_hit is not None:
                            st_c, en_c = comma_hit
                            out_spans.append((os_[st_c], oe_[en_c - 1]))
                            if en_c > min_pos:
                                min_pos = en_c


def _collect_v1_hex_spans(
    view: _MappedView | _LazyStripView,
    out_spans: list[tuple[int, int]],
    s_lower: str | None = None,
) -> None:
    s = view.text
    n = len(s)
    if n < 19:
        return
    sl = s.lower() if s_lower is None else s_lower
    os_ = view.orig_starts
    oe_ = view.orig_ends
    min_pos = 0
    pos = sl.find("v1")
    while pos != -1:
        i = pos
        pos = sl.find("v1", pos + 2)
        if i < min_pos:
            continue
        if not _has_left_boundary(s, os_, oe_, i, allow_underscore=True):
            continue
        p = i + 2
        if p < n and s[p] in ('"', "'"):
            if (
                (i > 0 and s[i - 1] == s[p])
                or (i == 0 and os_[0] > 0)
                or (i > 0 and os_[i] > oe_[i - 1])
            ):
                p += 1
        while p < n and s[p] in _V1_WHITESPACE:
            p += 1
        if p >= n or s[p] not in ("=", ":"):
            continue
        p += 1
        while p < n and s[p] in _V1_WHITESPACE:
            p += 1
        quoted = p < n and s[p] in ('"', "'")
        quote_char = s[p] if quoted else ""
        if quoted:
            p += 1
            while p < n and s[p] in _V1_WHITESPACE:
                p += 1
        hex_start = p
        while p < n and _is_hex_code(ord(s[p])):
            p += 1
        hex_len = p - hex_start
        right_after = p
        if quoted:
            while right_after < n and s[right_after] in _V1_WHITESPACE:
                right_after += 1
        right_ok = (
            p == n
            or (quoted and right_after < n and s[right_after] == quote_char)
            or not _is_ascii_alnum(ord(s[p]))
        )
        if hex_len >= 64 or (hex_len >= 16 and right_ok):
            out_spans.append((os_[hex_start], oe_[p - 1]))
            min_pos = (
                right_after + 1
                if (quoted and right_after < n and s[right_after] == quote_char)
                else p
            )


def _collect_credential_prefix_spans(
    view: _MappedView | _LazyStripView,
    out_spans: list[tuple[int, int]],
    s_lower: str | None = None,
) -> None:
    s = view.text
    n = len(s)
    if n < 5 or "_" not in s:
        return
    sl = s.lower() if s_lower is None else s_lower
    os_ = view.orig_starts
    oe_ = view.orig_ends
    min_pos = 0
    for i, body_start in _iter_substrings_sorted(sl, CREDENTIAL_PREFIXES):
        if i < min_pos:
            continue
        if not _has_left_boundary(s, os_, oe_, i, allow_underscore=True):
            continue
        prefix_len = body_start - i
        prefix_transformed = (
            view.decode_passes > 0 or (oe_[body_start - 1] - os_[i]) > prefix_len
        )
        body_end = body_start
        has_non_space_body = False
        while body_end < n:
            ch = s[body_end]
            if ch == "%":
                if _is_valid_percent_at(s, body_end):
                    dec_byte = (_hex_value(s[body_end + 1]) << 4) | _hex_value(s[body_end + 2])
                    if dec_byte == 0x20 and prefix_transformed and not has_non_space_body:
                        body_end += 3
                        continue
                    if (
                        dec_byte <= 0x20
                        or dec_byte == 0x7F
                        or (dec_byte < 0x80 and chr(dec_byte) in _CREDENTIAL_DELIMITERS)
                    ):
                        break
                    has_non_space_body = True
                    body_end += 3
                    continue
                has_non_space_body = True
                body_end += 1
            elif _is_credential_body_char(ch):
                has_non_space_body = True
                body_end += 1
            elif ch == "\\":
                nxt_bs = _consume_non_delimiter_backslash_escape(s, body_end, n)
                if nxt_bs > body_end:
                    has_non_space_body = True
                    body_end = nxt_bs
                else:
                    break
            else:
                break

        core_end = body_end
        if body_end > body_start and (body_end == n or not _is_credential_body_char(s[body_end])):
            trimmed = core_end
            while trimmed > body_start and s[trimmed - 1] == ".":
                trimmed -= 1
            if trimmed > body_start:
                core_end = trimmed

        if has_non_space_body and core_end > body_start:
            stars_start = core_end
            while stars_start > body_start and s[stars_start - 1] == "*":
                stars_start -= 1
            if stars_start == body_start:
                min_pos = max(body_end, body_start)
                continue
            out_spans.append((os_[i], oe_[core_end - 1]))
        min_pos = max(body_end, body_start)


def _merge_spans(spans: list[tuple[int, int]], text_len: int) -> list[tuple[int, int]]:
    valid = [(s, e) for s, e in spans if 0 <= s < e <= text_len]
    if len(valid) <= 1:
        return valid
    valid.sort(key=lambda item: (item[0], item[1]))
    merged: list[tuple[int, int]] = [valid[0]]
    for start, end in valid[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            if end > last_end:
                merged[-1] = (last_start, end)
        else:
            merged.append((start, end))
    return merged


def _apply_spans(text: str, spans: list[tuple[int, int]]) -> str:
    merged = _merge_spans(spans, len(text))
    if not merged:
        return text

    # Absorb any immediately preceding bare ESC, nF intermediates, or incomplete CSI
    # introducer/params bounded at prev_end (strictly O(N) total backward work) while
    # preserving complete SGR/CSI sequences (e.g. "\x1b[31m") so "[REDACTED]" can NEVER
    # fuse with ESC into "\x1b[R" or leave dangling CSI intros.
    extended: list[tuple[int, int]] = []
    prev_end = 0
    for start, end in merged:
        st = start
        while st > prev_end:
            prev = text[st - 1]
            if prev == "\x1b" or prev == "\x9b":
                st -= 1
                continue
            if prev == "[" and st - 2 >= prev_end and text[st - 2] == "\x1b":
                st -= 2
                continue
            code = ord(prev)
            if 0x20 <= code <= 0x3F:
                if code <= 0x2F:
                    k = st - 1
                    min_k = max(prev_end, st - _MAX_ESC_NF_INTERMEDIATES)
                    while k > min_k and 0x20 <= ord(text[k - 1]) <= 0x2F:
                        k -= 1
                    if (
                        k > prev_end
                        and text[k - 1] == "\x1b"
                        and (st - k) <= _MAX_ESC_NF_INTERMEDIATES
                    ):
                        st = k - 1
                        continue
                p_idx = st - 1
                while p_idx >= prev_end and 0x20 <= ord(text[p_idx]) <= 0x2F:
                    p_idx -= 1
                while p_idx >= prev_end and 0x30 <= ord(text[p_idx]) <= 0x3F:
                    p_idx -= 1
                if p_idx >= prev_end and text[p_idx] == "\x9b":
                    st = p_idx
                    continue
                if (
                    p_idx - 1 >= prev_end
                    and text[p_idx] == "["
                    and text[p_idx - 1] == "\x1b"
                ):
                    st = p_idx - 1
                    continue
            break
        extended.append((st, end))
        prev_end = end
    merged = _merge_spans(extended, len(text))

    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            parts.append(text[cursor:start])
        parts.append(REDACTED)
        cursor = end
    if cursor < len(text):
        parts.append(text[cursor:])
    return "".join(parts)


def _collect_url_userinfo_spans(
    view: _MappedView | _LazyStripView,
    out_spans: list[tuple[int, int]],
) -> None:
    s = view.text
    n = len(s)
    if n < 8 or "://" not in s or "@" not in s:
        return
    os_ = view.orig_starts
    oe_ = view.orig_ends
    pos = s.find("://")
    while pos != -1:
        if pos > 0 and _is_ascii_alnum(ord(s[pos - 1])):
            auth_start = pos + 3
            j = auth_start
            last_at = -1
            while j < n:
                ch = s[j]
                code = ord(ch)
                if (
                    code <= 0x20
                    or code >= 0x7F
                    or ch in ("/", "?", "#", '"', "'", "<", ">", "\\", ")", "]", "}")
                ):
                    break
                if ch == "@":
                    last_at = j
                j += 1
            if last_at > auth_start and last_at + 1 < j:
                userinfo = s[auth_start:last_at]
                if not _is_redacted_placeholder_token(userinfo):
                    out_spans.append((os_[auth_start], oe_[last_at - 1]))
            pos = s.find("://", j)
            continue
        pos = s.find("://", pos + 3)


def _scan_single_view(
    raw_view: _MappedView,
    view: _MappedView | _LazyStripView,
    explicit_matcher: _AhoCorasickMatcher | None,
    check_builtin: bool,
    out_spans: list[tuple[int, int]],
) -> None:
    if explicit_matcher is not None:
        explicit_matcher.collect_spans(view, out_spans)
    if not check_builtin:
        return
    sl = view.text.lower()
    tmask = _view_trigger_mask(view.text, sl)
    if tmask & 1:
        _collect_auth_scheme_spans(raw_view, view, out_spans, sl)
    if tmask & 2:
        _collect_v1_hex_spans(view, out_spans, sl)
    if tmask & 4:
        _collect_credential_prefix_spans(view, out_spans, sl)
    if tmask & 8:
        _collect_url_userinfo_spans(view, out_spans)


_BOUNDARY_SEP_CHARS = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c", "+", ":", "=", '"', "'"})
_TAIL_SPLIT_SEPS = frozenset({" ", "\t", "\n", "\r", ":", "+", "="})
_TAIL_COLLAPSE_SEPS = " \t\n\r:+"


def _has_head_token_trigger(
    s: str,
    explicit_matcher: _AhoCorasickMatcher | None,
    check_builtin: bool,
) -> bool:
    if not s:
        return False
    if explicit_matcher is not None and explicit_matcher.has_match(s):
        return True
    if not check_builtin:
        return False
    if "_" in s and _CREDENTIAL_CANDIDATE_RE.search(s) is not None:
        return True
    if _AUTH_CANDIDATE_RE.search(s) is not None:
        return True
    if ("=" in s or ":" in s) and _V1_HEAD_RE.search(s) is not None:
        return True
    if "://" in s and "@" in s:
        return True
    return False


def _tail_token_context(s: str) -> str:
    """Return the suffix of ``s`` from 32 chars before its trailing unbroken token (plus leading separators)."""
    if not s:
        return ""
    if len(s) <= 128:
        return s
    end = len(s)
    ws_pos = max(
        s.rfind(" ", 0, end),
        s.rfind("\t", 0, end),
        s.rfind("\n", 0, end),
        s.rfind("\r", 0, end),
    )
    tok_start = ws_pos + 1
    ctx_anchor = tok_start
    while ctx_anchor > 0 and s[ctx_anchor - 1] in _BOUNDARY_SEP_CHARS:
        ctx_anchor -= 1
    return s[max(0, ctx_anchor - 32) :]


def _find_clean_head_tail_splits(
    s: str,
    margin: int = 64,
    explicit_matcher: _AhoCorasickMatcher | None = None,
    check_builtin: bool = True,
) -> tuple[int, int, bool, bool]:
    """Return ``(head_split, tail_split, head_seam_active, head_reaches_start)``."""
    n = len(s)
    m_first = _ANY_CTRL_ONLY_RE.search(s)
    if m_first is None:
        return 0, n, False, False
    first_ctrl = m_first.start()
    last_ctrl = _find_last_ctrl_index(s, first_ctrl)
    if last_ctrl < 0:
        last_ctrl = first_ctrl

    # Clean head strictly before first_ctrl - margin, without splitting mid-token on a credential/auth/v1
    head_seam_active = False
    head_reaches_start = False
    if first_ctrl >= margin + 256:
        h = first_ctrl - margin
        ws_pos = max(
            s.rfind(" ", 0, h),
            s.rfind("\t", 0, h),
            s.rfind("\n", 0, h),
            s.rfind("\r", 0, h),
        )
        tok_start = ws_pos + 1
        ctx_anchor = tok_start
        while ctx_anchor > 0 and s[ctx_anchor - 1] in _BOUNDARY_SEP_CHARS:
            ctx_anchor -= 1
        ctx_start = max(0, ctx_anchor - 32)
        if _has_head_token_trigger(
            s[ctx_start : min(n, h + 16)], explicit_matcher, check_builtin
        ) or (
            check_builtin
            and ctx_anchor < tok_start
            and _V1_TRAILING_KEY_RE.search(s[ctx_start:ctx_anchor]) is not None
        ):
            if (h - ctx_start) <= 4096:
                head_split = ctx_start if ctx_start >= 256 else 0
            else:
                head_split = h
                head_seam_active = True
        else:
            head_split = h
            head_reaches_start = ctx_anchor == 0
    else:
        head_split = 0
    if head_split == 0:
        head_reaches_start = True

    # Advance past any ANSI tail starting at last_ctrl so we never split inside CSI / nF / 2-byte ESC
    pos = last_ctrl + 1
    if s[last_ctrl] == "\x1b" and pos < n:
        nxt = s[pos]
        nxt_code = ord(nxt)
        if nxt == "[":
            pos = _consume_csi_tail(s, pos + 1, pos)
        elif 0x20 <= nxt_code <= 0x2F:
            j = pos
            limit = min(n, pos + _MAX_ESC_NF_INTERMEDIATES)
            while j < limit and 0x20 <= ord(s[j]) <= 0x2F:
                j += 1
            if j < n and 0x30 <= ord(s[j]) <= 0x7E:
                pos = j + 1
        elif nxt_code < 0x80 and _is_two_byte_ecma48_esc(nxt_code):
            pos += 1
    elif s[last_ctrl] == "\x9b":
        pos = _consume_csi_tail(s, pos, pos)

    if pos < n and s[pos] in _TAIL_SPLIT_SEPS:
        tail_split = pos if (pos < n - 1) else n
    else:
        stop_at = min(n, pos + margin)
        while pos < stop_at and s[pos] not in _TAIL_SPLIT_SEPS:
            pos += 1
        if pos < n and s[pos] in _TAIL_SPLIT_SEPS:
            tail_split = pos if (pos < n - 1) else n
        else:
            tail_split = pos if (n - pos >= 256) else n
    if tail_split < n:
        ctrl_seg = s[head_split:tail_split]
        tail_seg = s[tail_split:]
        if ('"' in ctrl_seg and '"' in tail_seg) or ("'" in ctrl_seg and "'" in tail_seg):
            tail_split = n
    return head_split, tail_split, head_seam_active, head_reaches_start


def _clean_left_seam_tail(left: str, margin: int) -> str:
    if not left:
        return ""
    if left[-1] in _TAIL_COLLAPSE_SEPS or left[-1] == "=":
        p = len(left)
        trail_sep = ""
        if p > 0 and left[p - 1] in _TAIL_COLLAPSE_SEPS:
            s_end = p
            while p > 0 and left[p - 1] in _TAIL_COLLAPSE_SEPS:
                p -= 1
            trail_sep = ":" if ":" in left[p:s_end] else left[s_end - 1]
        eq_part = ""
        if p > 0 and left[p - 1] == "=":
            eq_part = "="
            p -= 1
            if p > 0 and left[p - 1] in _TAIL_COLLAPSE_SEPS:
                s_end = p
                while p > 0 and left[p - 1] in _TAIL_COLLAPSE_SEPS:
                    p -= 1
                eq_part = (":" if ":" in left[p:s_end] else " ") + eq_part
        if eq_part or (len(left) - p > 1):
            return left[max(0, p - margin) : p] + eq_part + trail_sep
    return left[-margin:]


def _clean_tail_seam_head(clean_tail: str, margin: int) -> str:
    if not clean_tail:
        return ""
    c0 = clean_tail[0]
    if c0 in _TAIL_COLLAPSE_SEPS or c0 in ("=", '"', "'"):
        p = 0
        n = len(clean_tail)
        out_prefix: list[str] = []
        if p < n and clean_tail[p] in ('"', "'"):
            out_prefix.append(clean_tail[p])
            p += 1
        sep_start = p
        while p < n and clean_tail[p] in _TAIL_COLLAPSE_SEPS:
            p += 1
        if p > sep_start:
            if ":" in clean_tail[sep_start:p]:
                out_prefix.append(":")
            else:
                out_prefix.append(clean_tail[sep_start])
        if p < n and clean_tail[p] == "=":
            out_prefix.append("=")
            p += 1
            while p < n and clean_tail[p] in " \t\n\r":
                p += 1
        return "".join(out_prefix) + clean_tail[p : p + margin]
    return clean_tail[:margin]


def _prefix_is_ansi_closed(prefix: str) -> bool:
    """Return ``True`` iff every ANSI/control sequence in ``prefix`` terminates strictly inside ``prefix``."""
    if not prefix:
        return True
    if _ANY_CTRL_ONLY_RE.search(prefix) is None:
        return True
    if len(prefix) > 4096:
        return False
    if _HAS_SWALLOWABLE_FINAL_RE.search(prefix) is not None:
        return False
    n = len(prefix)
    wm_osc = _CtrlStringWatermark()
    wm_st = _CtrlStringWatermark()
    search_ctrl = _ANY_CTRL_ONLY_RE.search
    _ord = ord
    i = 0
    while i < n:
        m = search_ctrl(prefix, i)
        if m is None:
            return True
        pos = m.start()
        code = _ord(prefix[pos])
        if code == 0x1B:
            if pos + 1 >= n:
                return False
            c1 = _ord(prefix[pos + 1])
            if c1 == 0x5B:
                if prefix.startswith(REDACTED, pos + 1):
                    i = pos + 1
                    continue
                j = pos + 2
                while j < n and 0x30 <= _ord(prefix[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= _ord(prefix[j]) <= 0x2F:
                    j += 1
                if j >= n or not (0x40 <= _ord(prefix[j]) <= 0x7E):
                    return False
                i = j + 1
                continue
            if c1 in (0x5D, 0x50, 0x58, 0x5E, 0x5F):
                t_end = _scan_control_string_term(
                    prefix, pos + 2, c1 == 0x5D, wm_osc if c1 == 0x5D else wm_st
                )
                if t_end <= 0:
                    return False
                i = t_end
                continue
            if 0x20 <= c1 <= 0x2F:
                j = pos + 1
                lim = min(n, pos + 1 + _MAX_ESC_NF_INTERMEDIATES)
                while j < lim and 0x20 <= _ord(prefix[j]) <= 0x2F:
                    j += 1
                if j >= n or not (0x30 <= _ord(prefix[j]) <= 0x7E):
                    return False
                i = j + 1
                continue
            if 0x30 <= c1 <= 0x7E:
                i = pos + 2
                continue
            i = pos + 1
            continue
        if code == 0x9B:
            j = pos + 1
            while j < n and 0x30 <= _ord(prefix[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= _ord(prefix[j]) <= 0x2F:
                j += 1
            if j >= n or not (0x40 <= _ord(prefix[j]) <= 0x7E):
                return False
            i = j + 1
            continue
        if code in _C1_CONTROL_STRING_INTRODUCERS:
            t_end = _scan_control_string_term(
                prefix, pos + 1, code == 0x9D, wm_osc if code == 0x9D else wm_st
            )
            if t_end <= 0:
                return False
            i = t_end
            continue
        i = pos + 1
    return True


def _has_seam_crossing_candidate(
    left_tail: str,
    right_head: str,
    explicit_matcher: _AhoCorasickMatcher | None,
    check_builtin: bool,
) -> bool:
    seam_cut = len(left_tail)
    if seam_cut == 0 or not right_head:
        return False
    joined = left_tail + right_head
    if explicit_matcher is not None and explicit_matcher.has_match(joined):
        return True
    if not check_builtin:
        return False
    if "authorization" in left_tail.lower() and _AUTH_CANDIDATE_RE.search(right_head) is not None:
        return True
    for rx in (_AUTH_CANDIDATE_RE, _V1_HEAD_RE, _CREDENTIAL_CANDIDATE_RE):
        for m in rx.finditer(joined):
            if m.start() < seam_cut:
                if m.end() >= seam_cut:
                    return True
                gap = joined[m.end() : seam_cut]
                if (
                    " " not in gap
                    and "\t" not in gap
                    and "\n" not in gap
                    and "\r" not in gap
                ):
                    return True
    return False


def _collect_spans_for_text(
    text: str,
    explicit_matcher: _AhoCorasickMatcher | None,
    *,
    check_builtin: bool = True,
) -> tuple[list[tuple[int, int]], bool]:
    """Build bounded decoded & lazy control-stripped views and collect original spans in O(N)."""
    only_builtin = explicit_matcher is None and check_builtin
    seam_margin = max(64, explicit_matcher.max_pattern_len if explicit_matcher is not None else 0)

    # Pre-Phase-1 O(N) fail-closed DoS check for huge control+decoy/escape floods BEFORE
    # allocating multi-pass mapped arrays (plain control-free text and small control spans skip this).
    if len(text) > (MAX_DERIVED_VIEW_CHARS // 4) and _ANY_CTRL_ONLY_RE.search(text) is not None:
        if (
            not only_builtin
            or _prestrip_trigger_mask(text) != 0
            or _could_strip_form_escape(text)
        ):
            h0, t0, _, _ = _find_clean_head_tail_splits(text, seam_margin, explicit_matcher, check_builtin)
            ctrl_span_len = t0 - h0
            if ctrl_span_len > (MAX_DERIVED_VIEW_CHARS // 4):
                ctrl_slice = text[h0:t0]
                (
                    p_has_ansi,
                    p_has_non_ansi,
                    _,
                    _,
                    p_has_2byte_ident,
                    _,
                    _,
                    _,
                    p_has_swallowable,
                    p_cs_mask,
                ) = _view_control_flags(ctrl_slice)
                p_has_selective_nfa = p_has_ansi and (
                    p_has_2byte_ident
                    or "\x1b[" in ctrl_slice
                    or "\x9b" in ctrl_slice
                    or _HAS_NF_ESC_RE.search(ctrl_slice) is not None
                )
                p_min_modes = (
                    (1 if p_has_ansi else 0)
                    + (1 if p_has_non_ansi else 0)
                    + (1 if p_cs_mask != _CS_KIND_NONE else 0)
                    + (1 if p_has_selective_nfa else 0)
                    + (1 if p_has_swallowable else 0)
                    + (1 if _has_decodable_escape(text) else 0)
                )
                if p_min_modes >= 2 and (p_min_modes * ctrl_span_len) > MAX_DERIVED_VIEW_CHARS:
                    return [], True

    base_views, exceeded, common_suf = _build_base_decode_views(
        text,
        enforce_ctrl_budget=True,
        only_builtin=only_builtin,
    )
    if exceeded:
        return [], True

    raw_view = base_views[0]
    spans: list[tuple[int, int]] = []
    for bv in base_views:
        _scan_single_view(raw_view, bv, explicit_matcher, check_builtin, spans)

    views: list[_MappedView] = list(base_views)
    seen_buckets: dict[tuple[object, ...], list[int]] = {}
    rem_passes_by_idx: list[int] = [len(base_views) - 1 - k for k in range(len(base_views))]

    def _bucket_key(v: _MappedView) -> tuple[object, ...]:
        if not v.text:
            return ("", 0)
        return (
            v.text,
            len(v.orig_starts),
            v.orig_starts[0],
            v.orig_starts[-1],
            v.orig_ends[0],
            v.orig_ends[-1],
            v.bs_level[0],
            v.bs_level[-1],
        )

    for idx_b, bv in enumerate(base_views):
        bkey = _bucket_key(bv)
        seen_buckets.setdefault(bkey, []).append(idx_b)

    derived_view_count = 0
    total_derived_view_chars = 0
    follow_up_queue: deque[_MappedView] = deque()
    follow_up_seen: set[tuple[int, int]] = set()

    def _find_or_register_full(v: _MappedView) -> tuple[int, bool, bool]:
        if not v.text:
            return -1, False, False
        bkey = _bucket_key(v)
        bucket = seen_buckets.get(bkey)
        if bucket is not None:
            for existing_idx in bucket:
                ex = views[existing_idx]
                if (
                    ex.orig_starts == v.orig_starts
                    and ex.orig_ends == v.orig_ends
                    and ex.bs_level == v.bs_level
                ):
                    return existing_idx, False, False
        if len(views) + derived_view_count >= MAX_TOTAL_VIEWS:
            return -1, False, True
        new_idx = len(views)
        views.append(v)
        rem_passes_by_idx.append(-1)
        if bucket is None:
            seen_buckets[bkey] = [new_idx]
        else:
            bucket.append(new_idx)
        return new_idx, True, False

    def _backfill_rem(chain: list[int], tail_rem: int) -> None:
        if tail_rem < 0 or not chain:
            return
        last_pos = len(chain) - 1
        for k, v_idx in enumerate(chain):
            rem_val = (last_pos - k) + tail_rem
            if rem_passes_by_idx[v_idx] < rem_val:
                rem_passes_by_idx[v_idx] = rem_val

    def _append_post_strip_decodes(start_idx: int, start_view: _MappedView) -> bool:
        nonlocal total_derived_view_chars
        known_start = rem_passes_by_idx[start_idx] if start_idx >= 0 else -1
        if known_start >= 0 and start_view.decode_passes + known_start > MAX_DECODE_PASSES:
            return True

        current = start_view
        remaining = MAX_DECODE_PASSES - current.decode_passes
        if remaining <= 0:
            if _has_decodable_escape(current.text):
                probe, probe_changed = _decode_one_mapped_pass(current)
                if probe_changed and probe.text != current.text:
                    return True
            if start_idx >= 0:
                rem_passes_by_idx[start_idx] = 0
            return False

        chain: list[int] = [start_idx] if start_idx >= 0 else []
        for step in range(1, remaining + 1):
            if not _has_decodable_escape(current.text):
                _backfill_rem(chain, 0)
                return False
            nxt, changed = _decode_one_mapped_pass(current)
            if not changed or nxt.text == current.text:
                _backfill_rem(chain, 0)
                return False
            total_derived_view_chars += len(nxt.text)
            if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                return True
            v_idx, added, cap_hit = _find_or_register_full(nxt)
            if cap_hit:
                return True
            if added:
                _scan_single_view(raw_view, nxt, explicit_matcher, check_builtin, spans)
            else:
                known_rem = rem_passes_by_idx[v_idx]
                if known_rem >= 0:
                    if nxt.decode_passes + known_rem > MAX_DECODE_PASSES:
                        return True
                    _backfill_rem(chain, known_rem + 1)
            if _ANY_CTRL_ONLY_RE.search(nxt.text) is not None:
                fkey = (v_idx, nxt.decode_passes)
                if fkey not in follow_up_seen:
                    if len(follow_up_seen) >= MAX_FOLLOW_UP_STRIPS:
                        return True
                    follow_up_seen.add(fkey)
                    follow_up_queue.append(nxt)
            chain.append(v_idx)
            current = nxt
            if step == remaining and _has_decodable_escape(current.text):
                probe, probe_changed = _decode_one_mapped_pass(current)
                if probe_changed and probe.text != current.text:
                    _backfill_rem(chain, 1)
                    return True

        _backfill_rem(chain, 0)
        return False

    # Suffix & stage-1 caches shared across Phase-2 base passes whenever prefixes are ANSI-closed.
    suf_strip_cache: dict[tuple[bool, int, int, bool, int, int, bool], tuple[str, bool, bool]] = {}
    suf_stage1_cache: dict[tuple[int, int, bool, int, bool], str] = {}
    suf_nfa_scanned: set[int] = set()
    ref_base = base_views[-1]
    use_suf_cache = (
        len(base_views) > 1
        and common_suf >= 256
        and _prefix_is_ansi_closed(ref_base.text[: len(ref_base.text) - common_suf])
    )
    common_suf_text = ref_base.text[len(ref_base.text) - common_suf :] if use_suf_cache else ""
    if use_suf_cache:
        suf_head_split, suf_tail_split, suf_head_seam_active, suf_head_reaches_prefix = (
            _find_clean_head_tail_splits(common_suf_text, seam_margin, explicit_matcher, check_builtin)
        )
        suf_clean_head = common_suf_text[:suf_head_split]
        suf_ctrl_part = common_suf_text[suf_head_split:suf_tail_split]
        suf_clean_tail = common_suf_text[suf_tail_split:]
        suf_has_ctrl = _ANY_CTRL_ONLY_RE.search(suf_ctrl_part) is not None
        suf_clean_head_preview = _clean_tail_seam_head(suf_clean_head, 32)
        suf_clean_head_ws_only = suf_clean_head_preview.strip(" \t\n\r\"'") == ""
        suf_clean_tail_preview = _clean_tail_seam_head(suf_clean_tail, 32)
        suf_ctrl_flags = _view_control_flags(suf_ctrl_part) if suf_has_ctrl else (
            False, False, False, False, False, False, False, False, False, _CS_KIND_NONE
        )
    else:
        suf_clean_head = ""
        suf_ctrl_part = ""
        suf_clean_tail = ""
        suf_has_ctrl = False
        suf_head_seam_active = False
        suf_head_reaches_prefix = False
        suf_clean_head_preview = ""
        suf_clean_head_ws_only = False
        suf_clean_tail_preview = ""
        suf_ctrl_flags = (
            False, False, False, False, False, False, False, False, False, _CS_KIND_NONE
        )
    suf_can_form_escape: bool | None = None
    suf_has_cs_body_esc: bool | None = None
    suf_prestrip_bits: int | None = None

    def _get_suf_prestrip_bits() -> int:
        nonlocal suf_prestrip_bits
        if suf_prestrip_bits is None:
            suf_prestrip_bits = _char_trigger_bits(
                _strip_exempt_clean_spans_for_precheck(common_suf_text)
            )
        return suf_prestrip_bits

    def _get_suf_can_form_escape() -> bool:
        nonlocal suf_can_form_escape
        if suf_can_form_escape is None:
            suf_can_form_escape = _could_strip_form_escape(suf_ctrl_part) if (use_suf_cache and suf_has_ctrl) else False
        return suf_can_form_escape

    def _get_suf_has_cs_body_esc() -> bool:
        nonlocal suf_has_cs_body_esc
        if suf_has_cs_body_esc is None:
            suf_has_cs_body_esc = (
                ("%" in suf_ctrl_part or "\\" in suf_ctrl_part)
                and (_CS_BODY_HAS_ESC_RE.search(suf_ctrl_part) is not None)
            ) if (use_suf_cache and suf_has_ctrl) else False
        return suf_has_cs_body_esc

    def _run_control_strip_matrix(base: _MappedView, *, allow_suf_cache: bool) -> bool:
        nonlocal total_derived_view_chars
        bs = base.text
        if _ANY_CTRL_ONLY_RE.search(bs) is None:
            return False

        prefix_len = len(bs) - common_suf
        prefix_part = bs[:prefix_len] if (allow_suf_cache and use_suf_cache and prefix_len >= 0) else ""
        base_can_use_suf = (
            allow_suf_cache
            and use_suf_cache
            and prefix_len >= 0
            and _prefix_is_ansi_closed(prefix_part)
        )
        prefix_has_ctrl = (
            (_ANY_CTRL_ONLY_RE.search(prefix_part) is not None) if base_can_use_suf else False
        )

        can_form_escape_cached: bool | None = None

        def _get_can_form_escape() -> bool:
            nonlocal can_form_escape_cached
            if can_form_escape_cached is None:
                if base_can_use_suf:
                    seam_pref = (
                        prefix_part
                        if len(prefix_part) <= 64
                        else prefix_part[
                            len(prefix_part)
                            - 16
                            - (1 if prefix_part[-17] == "\x1b" else 0) :
                        ]
                    )
                    can_form_escape_cached = (
                        _get_suf_can_form_escape()
                        or (prefix_has_ctrl and _could_strip_form_escape(prefix_part))
                        or _could_strip_form_escape(seam_pref + common_suf_text[:16])
                    )
                else:
                    can_form_escape_cached = _could_strip_form_escape(bs)
            return can_form_escape_cached

        if only_builtin:
            if (
                base_can_use_suf
                and not prefix_has_ctrl
                and '"' not in prefix_part
                and "'" not in prefix_part
                and "\\" not in prefix_part
            ):
                pre_bits = _char_trigger_bits(
                    _strip_exempt_clean_spans_for_precheck(prefix_part + "\x1b")
                ) | _get_suf_prestrip_bits()
                t_pre = _trigger_mask_from_bits(pre_bits)
            else:
                t_pre = _prestrip_trigger_mask(bs)
            if t_pre == 0 and not _get_can_form_escape():
                if (
                    ("\x1b" in bs or "\x9b" in bs)
                    and (bs.count("\x1b") + bs.count("\x9b")) >= MAX_NESTED_SGR_DEPTH
                ):
                    _, _, sgr_exc_early = _collapse_nested_sgr_view(
                        base, general_csi=False, pop_esc2=True
                    )
                    if sgr_exc_early:
                        return True
                return False

        if base_can_use_suf:
            if not prefix_has_ctrl:
                flags_tuple = suf_ctrl_flags
            else:
                pf = _view_control_flags(prefix_part)
                sf = suf_ctrl_flags
                flags_tuple = (
                    pf[0] or sf[0],
                    pf[1] or sf[1],
                    pf[2] or sf[2],
                    pf[3] or sf[3],
                    pf[4] or sf[4],
                    pf[5] or sf[5],
                    pf[6] or sf[6],
                    pf[7] or sf[7],
                    pf[8] or sf[8],
                    pf[9] | sf[9],
                )
        else:
            flags_tuple = _view_control_flags(bs)
        (
            has_ansi,
            has_non_ansi_ctrl,
            has_esc,
            has_c1,
            has_2byte_ident,
            has_2byte_alpha,
            has_esc2_78,
            has_esc2_other_digit,
            has_swallowable_final,
            cs_mask,
        ) = flags_tuple
        if not has_ansi and not has_non_ansi_ctrl:
            return False

        has_pct_or_bs = ("%" in bs) or ("\\" in bs)
        base_has_cs_body_esc_cached: bool | None = None

        def _get_base_has_cs_body_esc() -> bool:
            nonlocal base_has_cs_body_esc_cached
            if base_has_cs_body_esc_cached is None:
                if not has_pct_or_bs:
                    base_has_cs_body_esc_cached = False
                elif base_can_use_suf:
                    base_has_cs_body_esc_cached = _get_suf_has_cs_body_esc() or (
                        prefix_has_ctrl and (_CS_BODY_HAS_ESC_RE.search(prefix_part) is not None)
                    )
                else:
                    base_has_cs_body_esc_cached = _CS_BODY_HAS_ESC_RE.search(bs) is not None
            return base_has_cs_body_esc_cached

        has_non_digit_nfa = has_ansi and (
            has_2byte_alpha
            or "\x1b[" in bs
            or "\x9b" in bs
            or _HAS_NF_ESC_RE.search(bs) is not None
        )
        has_selective_nfa = has_non_digit_nfa or (has_ansi and has_2byte_ident)

        if not base_can_use_suf:
            bs_head_split, bs_tail_split, bs_head_seam_active, _ = _find_clean_head_tail_splits(
                bs, seam_margin, explicit_matcher, check_builtin
            )
            bs_clean_head = bs[:bs_head_split]
            bs_ctrl_part = bs[bs_head_split:bs_tail_split]
            bs_clean_tail = bs[bs_tail_split:]
            # Early O(1) fail-closed check when a single huge multi-mode flood is guaranteed
            # to exceed MAX_DERIVED_VIEW_CHARS across its mandatory strip modes.
            min_modes = (
                (1 if has_ansi else 0)
                + (1 if has_non_ansi_ctrl else 0)
                + (1 if cs_mask != _CS_KIND_NONE else 0)
                + (1 if has_selective_nfa else 0)
                + (1 if has_swallowable_final else 0)
            )
            if (
                min_modes >= 2
                and len(bs_ctrl_part) > 0
                and total_derived_view_chars + (min_modes * len(bs_ctrl_part)) > MAX_DERIVED_VIEW_CHARS
            ):
                return True
        else:
            bs_clean_head = ""
            bs_ctrl_part = ""
            bs_clean_tail = ""
            bs_head_seam_active = False

        seen_mode_keys: set[tuple[bool, int, int, bool, int, int]] = set()
        seen_no_hit_texts: set[str] = set()
        local_stage1_cache: dict[tuple[int, int, bool, int], str] = {}
        pref_stage1_cache: dict[tuple[int, int, bool, int], str] = {}

        def _strip_ctrl_text_cached(
            src_text: str,
            *,
            stage1_cache: dict[object, str],
            stage1_key: object,
            strip_all_controls: bool,
            cs_mode: int,
            unwrap_kind: int,
            strip_intro_2byte: bool,
            mode_2byte: int,
            preserve_mode: int,
            rx_full: re.Pattern[str] | None,
        ) -> str:
            if not strip_all_controls:
                assert rx_full is not None
                return rx_full.sub("", src_text)
            stage1 = stage1_cache.get(stage1_key)
            if stage1 is None:
                stage1 = _get_stage1_cs_regex(
                    cs_mode, unwrap_kind, strip_intro_2byte, preserve_mode, has_c1
                ).sub("", src_text)
                stage1_cache[stage1_key] = stage1
            if "\x1b" not in stage1 and _ANY_CTRL_ONLY_RE.search(stage1) is None:
                return stage1
            return _get_stage2_esc2_regex(mode_2byte).sub("", stage1)

        def _apply_mode(
            strip_all_controls: bool,
            cs_mode: int,
            unwrap_kind: int,
            strip_intro_2byte: bool,
            mode_2byte: int,
            preserve_mode: int,
        ) -> bool:
            nonlocal derived_view_count, total_derived_view_chars
            mkey = (
                strip_all_controls,
                cs_mode,
                unwrap_kind,
                strip_intro_2byte,
                mode_2byte,
                preserve_mode,
            )
            if mkey in seen_mode_keys:
                return False
            seen_mode_keys.add(mkey)

            rx: re.Pattern[str] | None = (
                _get_strip_regex(
                    strip_all_controls,
                    cs_mode,
                    unwrap_kind,
                    strip_intro_2byte,
                    mode_2byte,
                    preserve_mode,
                    has_c1,
                )
                if not strip_all_controls
                else None
            )

            if base_can_use_suf:
                if prefix_has_ctrl:
                    total_derived_view_chars += len(prefix_part)
                    if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                        return True
                    pref_out = _strip_ctrl_text_cached(
                        prefix_part,
                        stage1_cache=pref_stage1_cache,  # type: ignore[arg-type]
                        stage1_key=(cs_mode, unwrap_kind, strip_intro_2byte, preserve_mode),
                        strip_all_controls=strip_all_controls,
                        cs_mode=cs_mode,
                        unwrap_kind=unwrap_kind,
                        strip_intro_2byte=strip_intro_2byte,
                        mode_2byte=mode_2byte,
                        preserve_mode=preserve_mode,
                        rx_full=rx,
                    )
                    pref_changed = pref_out != prefix_part
                else:
                    pref_out = prefix_part
                    pref_changed = False

                suf_mkey = (
                    strip_all_controls,
                    cs_mode,
                    unwrap_kind,
                    strip_intro_2byte,
                    mode_2byte,
                    preserve_mode,
                    has_c1,
                )
                if not suf_has_ctrl:
                    suf_ctrl_out = suf_ctrl_part
                    suf_changed = False
                    suf_has_post_decode = False
                    used_cached_suf = True
                else:
                    cached = suf_strip_cache.get(suf_mkey)
                    if cached is None:
                        total_derived_view_chars += len(suf_ctrl_part)
                        if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                            return True
                        suf_ctrl_out = _strip_ctrl_text_cached(
                            suf_ctrl_part,
                            stage1_cache=suf_stage1_cache,  # type: ignore[arg-type]
                            stage1_key=(cs_mode, unwrap_kind, strip_intro_2byte, preserve_mode, has_c1),
                            strip_all_controls=strip_all_controls,
                            cs_mode=cs_mode,
                            unwrap_kind=unwrap_kind,
                            strip_intro_2byte=strip_intro_2byte,
                            mode_2byte=mode_2byte,
                            preserve_mode=preserve_mode,
                            rx_full=rx,
                        )
                        suf_changed = suf_ctrl_out != suf_ctrl_part
                        suf_has_post_decode = False
                        if suf_changed and (_get_suf_has_cs_body_esc() or _get_suf_can_form_escape()):
                            if (
                                ("%" in suf_ctrl_out or "\\" in suf_ctrl_out)
                                and _has_decodable_escape(suf_ctrl_out)
                            ):
                                suf_has_post_decode = True
                            elif suf_clean_head and _has_decodable_escape(
                                suf_clean_head[-16:] + suf_ctrl_out[:16]
                            ):
                                suf_has_post_decode = True
                            elif suf_clean_tail and _has_decodable_escape(
                                suf_ctrl_out[-16:] + suf_clean_tail[:16]
                            ):
                                suf_has_post_decode = True
                        suf_strip_cache[suf_mkey] = (suf_ctrl_out, suf_changed, suf_has_post_decode)
                        used_cached_suf = False
                    else:
                        suf_ctrl_out, suf_changed, suf_has_post_decode = cached
                        if not prefix_has_ctrl:
                            total_derived_view_chars += len(prefix_part)
                            if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                                return True
                        used_cached_suf = True

                if not pref_changed and not suf_changed:
                    return False
                if not pref_out and not suf_clean_head and not suf_ctrl_out and not suf_clean_tail:
                    return False

                derived_view_count += 1
                if len(views) + derived_view_count > MAX_TOTAL_VIEWS:
                    return True

                pref_post = (
                    pref_changed
                    and ("%" in pref_out or "\\" in pref_out)
                    and (_CS_BODY_HAS_ESC_RE.search(prefix_part) is not None or _could_strip_form_escape(prefix_part))
                    and _has_decodable_escape(pref_out)
                )
                first_suf_seg = suf_clean_head if suf_clean_head else suf_ctrl_out
                seam_pref_raw = (
                    prefix_part
                    if len(prefix_part) <= 64
                    else prefix_part[
                        len(prefix_part) - 16 - (1 if prefix_part[-17] == "\x1b" else 0) :
                    ]
                )
                seam0_post = (
                    has_pct_or_bs
                    and (pref_changed or (not suf_clean_head and suf_changed))
                    and _has_decodable_escape(pref_out[-16:] + first_suf_seg[:16])
                    and _could_strip_form_escape(seam_pref_raw + common_suf_text[:16])
                )
                may_post_decode = suf_has_post_decode or pref_post or seam0_post

                if not may_post_decode:
                    hit = False
                    if pref_out and _has_stripped_candidate(pref_out, explicit_matcher, check_builtin):
                        hit = True
                    elif pref_out and first_suf_seg and _has_seam_crossing_candidate(
                        pref_out[-seam_margin:], first_suf_seg[:seam_margin], explicit_matcher, check_builtin
                    ):
                        hit = True
                    elif (
                        suf_head_reaches_prefix
                        and pref_out
                        and (
                            bool(suf_clean_head)
                            or not suf_ctrl_out
                            or suf_ctrl_out[0] in _TAIL_COLLAPSE_SEPS
                            or suf_ctrl_out[0] in ("=", '"', "'")
                        )
                    ):
                        if suf_clean_head_ws_only:
                            ctrl_prev = _clean_tail_seam_head(suf_ctrl_out, 32)
                            tail_prev = (
                                suf_clean_tail_preview
                                if ctrl_prev.strip(" \t\n\r\"'") == ""
                                else ""
                            )
                            right_probe = suf_clean_head_preview + ctrl_prev + tail_prev
                        else:
                            right_probe = suf_clean_head_preview
                        if right_probe and _has_seam_crossing_candidate(
                            _tail_token_context(pref_out),
                            right_probe,
                            explicit_matcher,
                            check_builtin,
                        ):
                            hit = True
                    if not hit and not used_cached_suf and suf_ctrl_out:
                        if suf_head_seam_active or _has_stripped_candidate(
                            suf_ctrl_out, explicit_matcher, check_builtin
                        ):
                            hit = True
                        elif suf_clean_head and _has_seam_crossing_candidate(
                            suf_clean_head[-seam_margin:], suf_ctrl_out[:seam_margin], explicit_matcher, check_builtin
                        ):
                            hit = True
                        elif suf_clean_tail and _has_seam_crossing_candidate(
                            _clean_left_seam_tail(suf_ctrl_out, seam_margin),
                            _clean_tail_seam_head(suf_clean_tail, seam_margin),
                            explicit_matcher,
                            check_builtin,
                        ):
                            hit = True
                    if not hit:
                        return False
            else:
                total_derived_view_chars += len(bs_ctrl_part)
                if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                    return True
                ctrl_out = _strip_ctrl_text_cached(
                    bs_ctrl_part,
                    stage1_cache=local_stage1_cache,  # type: ignore[arg-type]
                    stage1_key=(cs_mode, unwrap_kind, strip_intro_2byte, preserve_mode),
                    strip_all_controls=strip_all_controls,
                    cs_mode=cs_mode,
                    unwrap_kind=unwrap_kind,
                    strip_intro_2byte=strip_intro_2byte,
                    mode_2byte=mode_2byte,
                    preserve_mode=preserve_mode,
                    rx_full=rx,
                )
                if ctrl_out == bs_ctrl_part:
                    return False
                if not bs_clean_head and not ctrl_out and not bs_clean_tail:
                    return False

                derived_view_count += 1
                if len(views) + derived_view_count > MAX_TOTAL_VIEWS:
                    return True

                may_post_decode = False
                if has_pct_or_bs and (_get_base_has_cs_body_esc() or _get_can_form_escape()):
                    if ("%" in ctrl_out or "\\" in ctrl_out) and _has_decodable_escape(ctrl_out):
                        may_post_decode = True
                    elif bs_clean_head and _has_decodable_escape(bs_clean_head[-16:] + ctrl_out[:16]):
                        may_post_decode = True
                    elif bs_clean_tail and _has_decodable_escape(ctrl_out[-16:] + bs_clean_tail[:16]):
                        may_post_decode = True

                if not may_post_decode:
                    hit_head_seam = bs_head_seam_active or (
                        bool(bs_clean_head)
                        and _has_seam_crossing_candidate(
                            bs_clean_head[-seam_margin:], ctrl_out[:seam_margin], explicit_matcher, check_builtin
                        )
                    )
                    hit_tail_seam = (not hit_head_seam) and bool(bs_clean_tail) and _has_seam_crossing_candidate(
                        _clean_left_seam_tail(ctrl_out, seam_margin),
                        _clean_tail_seam_head(bs_clean_tail, seam_margin),
                        explicit_matcher,
                        check_builtin,
                    )
                    if not hit_head_seam and not hit_tail_seam:
                        if ctrl_out in seen_no_hit_texts:
                            return False
                        if not _has_stripped_candidate(ctrl_out, explicit_matcher, check_builtin):
                            seen_no_hit_texts.add(ctrl_out)
                            return False

            if rx is None:
                rx = _get_strip_regex(
                    strip_all_controls,
                    cs_mode,
                    unwrap_kind,
                    strip_intro_2byte,
                    mode_2byte,
                    preserve_mode,
                    has_c1,
                )
            lazy_v = _strip_lazy_by_regex(base, rx)
            if lazy_v is None:
                return False

            _scan_single_view(raw_view, lazy_v, explicit_matcher, check_builtin, spans)

            if may_post_decode:
                needs_decode = _get_base_has_cs_body_esc() or (
                    _get_can_form_escape() and _has_strip_bridged_escape(lazy_v)
                )
                if needs_decode:
                    mat_v = lazy_v.materialize()
                    v_idx, _, cap_hit = _find_or_register_full(mat_v)
                    if cap_hit:
                        return True
                    if _append_post_strip_decodes(v_idx, mat_v):
                        return True
            return False

        def _emit_esc_modes(
            cs_mode: int,
            unwrap_kind: int,
            strip_intro_2byte: bool,
            preserve_mode: int,
            *,
            skip_all: bool = False,
        ) -> bool:
            if not (skip_all and not has_2byte_alpha and not has_esc2_other_digit):
                if _apply_mode(True, cs_mode, unwrap_kind, strip_intro_2byte, _ESC2_VT100, preserve_mode):
                    return True
            if has_esc2_78:
                if _apply_mode(True, cs_mode, unwrap_kind, strip_intro_2byte, _ESC2_NON_IDENT, preserve_mode):
                    return True
            if has_esc2_other_digit:
                if _apply_mode(True, cs_mode, unwrap_kind, strip_intro_2byte, _ESC2_NON_ALPHA, preserve_mode):
                    return True
            if has_2byte_alpha and not skip_all:
                if _apply_mode(True, cs_mode, unwrap_kind, strip_intro_2byte, _ESC2_ALL, preserve_mode):
                    return True
            return False

        # Mode 0: Single-pass O(N) stack-based nested SGR/CSI collapsing (depth 20,000+
        # in O(N), fail-closed past MAX_NESTED_SGR_DEPTH = 65_536) + VT500-aborted control
        # strings/CSI/nF & unbounded ST bridges.
        def _scan_and_postdecode_full_view(candidate: _MappedView) -> bool:
            nonlocal derived_view_count, total_derived_view_chars
            total_derived_view_chars += len(candidate.text)
            if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                return True
            derived_view_count += 1
            if len(views) + derived_view_count > MAX_TOTAL_VIEWS:
                return True
            cand_text = candidate.text
            cand_may_post = (
                has_pct_or_bs
                and ("%" in cand_text or "\\" in cand_text)
                and (_get_base_has_cs_body_esc() or _get_can_form_escape())
            )
            if cand_may_post or _has_stripped_candidate(cand_text, explicit_matcher, check_builtin):
                _scan_single_view(raw_view, candidate, explicit_matcher, check_builtin, spans)
                if cand_may_post:
                    v_idx, _, cap_hit = _find_or_register_full(candidate)
                    if cap_hit:
                        return True
                    if _append_post_strip_decodes(v_idx, candidate):
                        return True
            return False

        collapsed_work_bases: list[_MappedView] = [base]
        if has_ansi:
            sgr_v, sgr_changed, sgr_exc = _collapse_nested_sgr_view(
                base, general_csi=False, pop_esc2=True
            )
            if sgr_exc:
                return True
            if sgr_changed and sgr_v is not None:
                if _scan_and_postdecode_full_view(sgr_v):
                    return True
                collapsed_work_bases.append(sgr_v)
            csi_v, csi_changed, csi_exc = _collapse_nested_sgr_view(
                base, general_csi=True, pop_esc2=True
            )
            if csi_exc:
                return True
            if csi_changed and csi_v is not None and (sgr_v is None or csi_v.text != sgr_v.text):
                if _scan_and_postdecode_full_view(csi_v):
                    return True
                collapsed_work_bases.append(csi_v)

        for wb in collapsed_work_bases:
            vt_abort_v = _strip_vt500_abort_view(wb)
            if vt_abort_v is not None:
                if _scan_and_postdecode_full_view(vt_abort_v):
                    return True

        # Mode 1: Full ANSI strip (CSI/nF/terminated control strings/all 2-byte ESC)
        if has_ansi:
            if _apply_mode(False, _CS_STRIP_ALL, _CS_KIND_NONE, False, _ESC2_ALL, _PRESERVE_NONE):
                return True

        # Mode 2: Full ANSI + all non-ANSI controls
        if has_non_ansi_ctrl:
            if _apply_mode(True, _CS_STRIP_ALL, _CS_KIND_NONE, False, _ESC2_ALL, _PRESERVE_NONE):
                return True

        def _apply_vt_refusion_mode() -> bool:
            nonlocal derived_view_count, total_derived_view_chars
            cur_ref_v: _MappedView = base
            ref_changed_any = False
            ref_converged = False
            for _ in range(_MAX_VT_REFUSION_PASSES):
                total_derived_view_chars += len(cur_ref_v.text)
                if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                    return True
                lazy_ref = _strip_lazy_by_regex(cur_ref_v, _INNER_REFUSION_RE)
                if lazy_ref is None:
                    ref_converged = True
                    break
                ref_changed_any = True
                derived_view_count += 1
                if len(views) + derived_view_count > MAX_TOTAL_VIEWS:
                    return True
                ref_text = lazy_ref.text
                ref_may_post = (
                    has_pct_or_bs
                    and ("%" in ref_text or "\\" in ref_text)
                    and (_get_base_has_cs_body_esc() or _get_can_form_escape())
                )
                if ref_may_post or _has_stripped_candidate(ref_text, explicit_matcher, check_builtin):
                    _scan_single_view(raw_view, lazy_ref, explicit_matcher, check_builtin, spans)
                    if ref_may_post:
                        mat_ref = lazy_ref.materialize()
                        v_idx, _, cap_hit = _find_or_register_full(mat_ref)
                        if cap_hit:
                            return True
                        if _append_post_strip_decodes(v_idx, mat_ref):
                            return True
                        cur_ref_v = mat_ref
                        if not _HAS_ANSI_RE.search(cur_ref_v.text):
                            ref_converged = True
                            break
                        continue
                if not _HAS_ANSI_RE.search(ref_text):
                    ref_converged = True
                    if _ANY_CTRL_ONLY_RE.search(ref_text) is not None:
                        cur_ref_v = lazy_ref.materialize()
                    else:
                        ref_changed_any = False
                    break
                cur_ref_v = lazy_ref.materialize()
            if not ref_converged and (
                _HAS_VT_REFUSION_RE.search(cur_ref_v.text) is not None
                or _HAS_NESTED_CSI_RE.search(cur_ref_v.text) is not None
            ):
                return True
            if ref_changed_any and _ANY_CTRL_ONLY_RE.search(cur_ref_v.text) is not None:
                total_derived_view_chars += len(cur_ref_v.text)
                if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                    return True
                final_ref_rx = _get_strip_regex(
                    True, _CS_STRIP_ALL, _CS_KIND_NONE, False, _ESC2_ALL, _PRESERVE_NONE, has_c1
                )
                lazy_fin = _strip_lazy_by_regex(cur_ref_v, final_ref_rx)
                if lazy_fin is not None:
                    derived_view_count += 1
                    if len(views) + derived_view_count > MAX_TOTAL_VIEWS:
                        return True
                    fin_text = lazy_fin.text
                    fin_may_post = (
                        has_pct_or_bs
                        and ("%" in fin_text or "\\" in fin_text)
                        and (_get_base_has_cs_body_esc() or _get_can_form_escape())
                    )
                    if fin_may_post or _has_stripped_candidate(
                        fin_text, explicit_matcher, check_builtin
                    ):
                        _scan_single_view(raw_view, lazy_fin, explicit_matcher, check_builtin, spans)
                        if fin_may_post:
                            mat_fin = lazy_fin.materialize()
                            v_idx, _, cap_hit = _find_or_register_full(mat_fin)
                            if cap_hit:
                                return True
                            if _append_post_strip_decodes(v_idx, mat_fin):
                                return True
            return False

        # Mode 2b: VT500/ECMA-48 C0/DEL and nested-CSI re-fusion (bounded O(N) fixed-point)
        # Skip redundant fixed-point failure when stack-based collapsing already flattened nesting.
        if has_ansi and len(collapsed_work_bases) == 1 and (
            (has_non_ansi_ctrl and _HAS_VT_REFUSION_RE.search(bs) is not None)
            or _HAS_NESTED_CSI_RE.search(bs) is not None
        ):
            if _apply_vt_refusion_mode():
                return True

        # Modes 3a/3b/3c: Exact equivalence classes for 2-byte ESC before identifier chars
        if has_2byte_ident:
            if _emit_esc_modes(_CS_STRIP_ALL, _CS_KIND_NONE, False, _PRESERVE_NONE, skip_all=True):
                return True

        seen_token_lead_keys: set[tuple[int, bool, int]] = set()

        def _apply_token_lead_mode(
            cs_mode: int,
            strip_intro_2byte: bool,
            mode_2byte: int,
        ) -> bool:
            nonlocal derived_view_count, total_derived_view_chars
            tl_key = (cs_mode, strip_intro_2byte, mode_2byte)
            if tl_key in seen_token_lead_keys:
                return False
            seen_token_lead_keys.add(tl_key)

            total_derived_view_chars += len(bs)
            if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                return True

            lazy_v = _strip_token_lead_view(
                base,
                cs_mode=cs_mode,
                strip_intro_2byte=strip_intro_2byte,
                mode_2byte=mode_2byte,
                explicit_matcher=explicit_matcher,
                check_builtin=check_builtin,
            )
            if lazy_v is None:
                return False

            derived_view_count += 1
            if len(views) + derived_view_count > MAX_TOTAL_VIEWS:
                return True

            tl_text = lazy_v.text
            may_post_decode = (
                has_pct_or_bs
                and ("%" in tl_text or "\\" in tl_text)
                and (_get_base_has_cs_body_esc() or _get_can_form_escape())
            )
            if not may_post_decode and not _has_stripped_candidate(
                tl_text, explicit_matcher, check_builtin
            ):
                return False

            _scan_single_view(raw_view, lazy_v, explicit_matcher, check_builtin, spans)

            if may_post_decode:
                needs_decode = _get_base_has_cs_body_esc() or (
                    _get_can_form_escape() and _has_strip_bridged_escape(lazy_v)
                )
                if needs_decode:
                    mat_v = lazy_v.materialize()
                    v_idx, _, cap_hit = _find_or_register_full(mat_v)
                    if cap_hit:
                        return True
                    if _append_post_strip_decodes(v_idx, mat_v):
                        return True
            return False

        def _emit_token_lead_esc_modes(
            cs_mode: int,
            strip_intro_2byte: bool,
        ) -> bool:
            if _apply_token_lead_mode(cs_mode, strip_intro_2byte, _ESC2_VT100):
                return True
            if has_esc2_78:
                if _apply_token_lead_mode(cs_mode, strip_intro_2byte, _ESC2_NON_IDENT):
                    return True
            if has_esc2_other_digit:
                if _apply_token_lead_mode(cs_mode, strip_intro_2byte, _ESC2_NON_ALPHA):
                    return True
            if has_2byte_alpha:
                if _apply_token_lead_mode(cs_mode, strip_intro_2byte, _ESC2_ALL):
                    return True
            return False

        # Selective ANSI O(N) NFA: catches arbitrary multi-CSI / erase-cursor / digit-param CSI /
        # nF ESC / mixed 2-byte ESC (alpha + digit) splits across built-ins and explicit secrets in linear time.
        # Uses 5-bit per-kind control-string unwrap masks so coexisting CS families (e.g. DCS + APC)
        # can be stripped/unwrapped selectively.
        if has_selective_nfa:
            if cs_mask == _CS_KIND_NONE:
                nfa_modes: tuple[int, ...] = (0,)
            elif has_non_digit_nfa and _popcount5(cs_mask) >= 2:
                mode_list: list[int] = [0, cs_mask]
                for k_bit in (
                    _CS_KIND_OSC,
                    _CS_KIND_DCS,
                    _CS_KIND_SOS,
                    _CS_KIND_PM,
                    _CS_KIND_APC,
                ):
                    if cs_mask & k_bit:
                        mode_list.append(k_bit)
                nfa_modes = tuple(mode_list)
            else:
                nfa_modes = (0, cs_mask)
            for nfa_unwrap_mask in nfa_modes:
                if base_can_use_suf and nfa_unwrap_mask in suf_nfa_scanned:
                    nfa_stop = prefix_len + seam_margin
                else:
                    nfa_stop = -1
                nfa_charge = (
                    min(len(bs), nfa_stop)
                    if nfa_stop >= 0
                    else (len(bs_ctrl_part) if (not base_can_use_suf and len(bs_ctrl_part) > 0) else len(bs))
                )
                total_derived_view_chars += nfa_charge
                if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                    return True
                if _scan_selective_ansi_nfa(
                    raw_view,
                    base,
                    cs_unwrap_mask=nfa_unwrap_mask,
                    explicit_matcher=explicit_matcher,
                    check_builtin=check_builtin,
                    out_spans=spans,
                    stop_after=nfa_stop,
                ):
                    return True
                if base_can_use_suf:
                    suf_nfa_scanned.add(nfa_unwrap_mask)

        # Mode 3p (CRITICAL-1 + TokenLead O(N) lookahead): preserve swallowable CSI & nF-ESC ident finals
        # on core strip modes + unwrap-all ONLY when needed. TokenLead is only needed when selective NFA
        # did not run or post-strip escape decoding may be formed; _PRESERVE_ALL_IDENT additionally runs
        # when both ':' and '=' appear (for CSI-split Authorization header names).
        if has_swallowable_final:
            need_token_lead = (not has_selective_nfa) or (
                has_pct_or_bs and (_get_base_has_cs_body_esc() or _get_can_form_escape())
            )
            if need_token_lead:
                if _emit_token_lead_esc_modes(_CS_STRIP_ALL, False):
                    return True
                if cs_mask != _CS_KIND_NONE:
                    if _emit_token_lead_esc_modes(_CS_STRIP_NONE, True):
                        return True
                    if has_esc:
                        if _emit_token_lead_esc_modes(_CS_STRIP_NONE, False):
                            return True
            eq_pos_bs = bs.find("=")
            if need_token_lead or (
                eq_pos_bs != -1 and eq_pos_bs + 1 < len(bs) and (":" in bs)
            ):
                if _emit_esc_modes(_CS_STRIP_ALL, _CS_KIND_NONE, False, _PRESERVE_ALL_IDENT):
                    return True
                if cs_mask != _CS_KIND_NONE:
                    if _emit_esc_modes(_CS_STRIP_NONE, _CS_KIND_NONE, True, _PRESERVE_ALL_IDENT):
                        return True
                    if has_esc:
                        if _emit_esc_modes(_CS_STRIP_NONE, _CS_KIND_NONE, False, _PRESERVE_ALL_IDENT):
                            return True

        # Mode 3d (5-bit selective unwrap):
        if cs_mask & _CS_KIND_APC:
            if _emit_esc_modes(_CS_STRIP_SELECTIVE, _CS_KIND_APC, False, _PRESERVE_NONE):
                return True
            if _emit_esc_modes(_CS_STRIP_SELECTIVE, _CS_KIND_APC, True, _PRESERVE_NONE):
                return True

        if _popcount5(cs_mask) >= 2:
            for target_kind in _NON_APC_CS_KINDS:
                if cs_mask & target_kind:
                    if _emit_esc_modes(_CS_STRIP_SELECTIVE, target_kind, True, _PRESERVE_NONE):
                        return True
            for keep_kind in _KEEP_INTRO_CHAR_CS_KINDS:
                if cs_mask & keep_kind:
                    if _emit_esc_modes(_CS_STRIP_SELECTIVE, keep_kind, False, _PRESERVE_NONE):
                        return True

        # Mode 4: Unwrap all control strings stripping 2-byte introducers
        if cs_mask != _CS_KIND_NONE:
            if _emit_esc_modes(_CS_STRIP_NONE, _CS_KIND_NONE, True, _PRESERVE_NONE):
                return True

        # Mode 5: Unwrap all control strings stripping only bare ESC (keeps '_', 'P', 'X', '^', ']')
        if has_esc and cs_mask != _CS_KIND_NONE:
            if _emit_esc_modes(_CS_STRIP_NONE, _CS_KIND_NONE, False, _PRESERVE_NONE):
                return True

        return False

    # Phase 2: Process ALL base views from r_end down to r_start (NO intermediate-pass skipping!).
    for idx in range(len(base_views) - 1, -1, -1):
        if _run_control_strip_matrix(base_views[idx], allow_suf_cache=True):
            return [], True

    # Phase 3: Bounded follow-up strip queue when post-strip decoding revealed new ANSI/controls.
    while follow_up_queue:
        q_view = follow_up_queue.popleft()
        if _run_control_strip_matrix(q_view, allow_suf_cache=False):
            return [], True

    return spans, False


def _redact_explicit_secrets_only(text: str, control_secrets: Sequence[str]) -> str:
    if not text or not control_secrets:
        return text
    expanded = _expand_explicit_secrets(control_secrets)
    if not expanded:
        return text
    matcher = _AhoCorasickMatcher(expanded)
    spans, exceeded = _collect_spans_for_text(text, matcher, check_builtin=False)
    if exceeded:
        return REDACTED
    if not spans:
        return text
    return _apply_spans(text, spans)


def redact_secrets(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Redact Paymos credentials, auth schemes, webhook ``v1=`` signatures, and explicit secrets in O(N)."""
    if not isinstance(text, str) or not text:
        return ""

    expanded = _expand_explicit_secrets(secrets)
    if not expanded:
        if (
            ("\x1b" in text or "\x9b" in text)
            and (text.count("\x1b") + text.count("\x9b")) >= MAX_NESTED_SGR_DEPTH
        ):
            init_chk = _MappedView(
                text,
                _IdentitySeq(len(text), 0),
                _IdentitySeq(len(text), 1),
                _IdentitySeq(len(text), 2),
                0,
            )
            _, _, sgr_exc_top = _collapse_nested_sgr_view(
                init_chk, general_csi=False, pop_esc2=True
            )
            if sgr_exc_top:
                return REDACTED
        if not _BUILTIN_TRIGGER_RE.search(text):
            return text
        if not _CTRL_OR_ESCAPE_RE.search(text) and not _CLEAN_BUILTIN_RE.search(text):
            return text

    matcher = _AhoCorasickMatcher(expanded) if expanded else None

    spans, exceeded = _collect_spans_for_text(text, matcher, check_builtin=True)
    if exceeded:
        return REDACTED
    if not spans:
        return text

    result = _apply_spans(text, spans)

    check_spans, check_exceeded = _collect_spans_for_text(result, matcher, check_builtin=True)
    if check_exceeded or check_spans:
        return REDACTED
    return result


def sanitize_for_display(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Redact all secrets and strip ANSI/control characters for safe display and logging."""
    if not isinstance(text, str) or not text:
        return ""
    work = text
    control_bearing = [
        s
        for s in secrets
        if isinstance(s, str) and s and (contains_control_char(s) or contains_lone_surrogate(s))
    ]
    if control_bearing:
        work = _redact_explicit_secrets_only(work, control_bearing)
    work = redact_secrets(work, secrets)
    scrubbed = scrub_control_chars(work)
    return (work if scrubbed == work else redact_secrets(scrubbed, secrets)).strip()


def redact_and_truncate(
    text: str | None,
    max_length: int,
    secrets: Sequence[str] = (),
    *,
    ellipsis: str = "...",
) -> str:
    """Sanitize ``text`` for display and safely truncate to ``<= max_length`` characters."""
    if (
        not isinstance(text, str)
        or not text
        or isinstance(max_length, bool)
        or not isinstance(max_length, int)
        or max_length <= 0
    ):
        return ""

    sanitized = sanitize_for_display(text, secrets)
    if len(sanitized) <= max_length:
        return sanitized

    safe_ellipsis = sanitize_for_display(ellipsis, secrets)
    if len(safe_ellipsis) > max_length:
        safe_ellipsis = ""
    cut = max_length - len(safe_ellipsis)

    marker_len = len(REDACTED)
    search_pos = 0
    while True:
        found = sanitized.find(REDACTED, search_pos)
        if found < 0 or found >= cut:
            break
        if found < cut < found + marker_len:
            cut = found
            break
        search_pos = found + marker_len

    if safe_ellipsis:
        while cut > 0 and sanitized[cut - 1] == " ":
            cut -= 1

    out = sanitized[:cut] + safe_ellipsis
    if contains_control_char(out) or redact_secrets(out, secrets) != out:
        return REDACTED if max_length >= len(REDACTED) else ""
    return out


def contains_secret_or_credential(value: str | None, secrets: Sequence[str] = ()) -> bool:
    """Return ``True`` if ``value`` contains any anchored Paymos prefix or redactable secret."""
    if not isinstance(value, str) or not value:
        return False
    if contains_anchored_secret_prefix(value):
        return True
    return redact_secrets(value, secrets) != value


def is_clean_allowing_widget_token(value: str | None, secrets: Sequence[str] = ()) -> bool:
    """Return ``True`` if ``value`` contains no secrets, while permitting uppercase/benign ``WGT_*`` tokens.

    Rejects non-widget anchored secret prefixes (``pk_``, ``rk_``, ``sk_``, ``rs_``, ``whsec_``)
    and any auth scheme / webhook signature / explicit secret, while allowing legitimate
    case-sensitive non-lowercase widget tokens such as ``WGT_123`` or ``WGT_.abc123``.
    """
    if not isinstance(value, str) or not value:
        return True
    if contains_non_widget_secret_prefix(value):
        return False
    probe = _WIDGET_PREFIX_REPLACE_RE.sub(r"\1wid_", value)
    return redact_secrets(probe, secrets) == probe


def redact_header_value(
    header_name: str | None,
    header_value: str | None,
    secrets: Sequence[str] = (),
) -> str:
    """Redact a single HTTP header value, failing closed on sensitive headers (incl. cookies)."""
    if not isinstance(header_value, str):
        return ""
    if isinstance(header_name, str) and header_name.strip().lower() in SENSITIVE_HEADER_NAMES:
        return REDACTED
    return redact_secrets(header_value, secrets)


def _redact_url_string(url: str, secrets: Sequence[str]) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return redact_secrets(url, secrets)
    if not parts.scheme or not parts.netloc:
        return redact_secrets(url, secrets)
    netloc = parts.netloc
    if "@" in netloc:
        _, hostport = netloc.rsplit("@", 1)
        netloc = f"{REDACTED}@{hostport}"
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        mutated = False
        new_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            clean_k = redact_secrets(k, secrets)
            if _is_sensitive_object_key(k):
                mutated = True
                new_pairs.append((clean_k, REDACTED))
            else:
                clean_v = redact_secrets(v, secrets)
                if clean_k != k or clean_v != v:
                    mutated = True
                new_pairs.append((clean_k, clean_v))
        if mutated:
            query = urlencode(new_pairs)
    rebuilt = urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))
    return redact_secrets(rebuilt, secrets)


def redact_object(
    value: object,
    secrets: Sequence[str] = (),
    *,
    max_depth: int = MAX_REDACT_OBJECT_DEPTH,
    max_nodes: int = MAX_REDACT_OBJECT_NODES,
) -> object:
    """Deeply scrub dicts (including keys), lists, tuples, sets, exceptions, and URLs.

    Executes in O(V + E) on diamond DAGs via depth-scoped memoization, detects true cycles
    (``"[Circular]"``), and fails closed to ``"[REDACTED]"`` past ``max_depth`` or ``max_nodes``.
    """
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
        max_depth = 0
    if isinstance(max_nodes, bool) or not isinstance(max_nodes, int) or max_nodes < 1:
        max_nodes = 1
    active: set[int] = set()
    memo: dict[tuple[int, int], object] = {}
    visited_nodes = 0
    budget_exceeded = False

    def _walk(obj: object, depth: int) -> tuple[object, bool]:
        nonlocal visited_nodes, budget_exceeded
        if budget_exceeded:
            return REDACTED, False
        visited_nodes += 1
        if visited_nodes > max_nodes:
            budget_exceeded = True
            return REDACTED, False

        if obj is None or isinstance(obj, (bool, int, float)):
            return obj, False
        if isinstance(obj, str):
            if "://" in obj and ("@" in obj or "?" in obj):
                return _redact_url_string(obj, secrets), False
            return redact_secrets(obj, secrets), False
        if isinstance(obj, (bytes, bytearray)):
            try:
                decoded = bytes(obj).decode("utf-8", errors="replace")
            except Exception:
                return REDACTED, False
            return redact_secrets(decoded, secrets), False
        if depth > max_depth:
            return REDACTED, False

        oid = id(obj)
        if oid in active:
            return "[Circular]", True

        rem_depth = max_depth - depth
        mkey = (oid, rem_depth)
        if mkey in memo:
            return memo[mkey], False

        active.add(oid)
        saw_cycle = False
        try:
            res: object
            if isinstance(obj, BaseException):
                exc_out: dict[str, object] = {
                    "type": redact_secrets(type(obj).__name__, secrets),
                    "message": redact_secrets(str(obj), secrets),
                }
                if obj.__cause__ is not None:
                    c_val, c_cyc = _walk(obj.__cause__, depth + 1)
                    saw_cycle = saw_cycle or c_cyc
                    exc_out["cause"] = c_val
                elif obj.__context__ is not None and not obj.__suppress_context__:
                    c_val, c_cyc = _walk(obj.__context__, depth + 1)
                    saw_cycle = saw_cycle or c_cyc
                    exc_out["context"] = c_val
                res = exc_out
            elif isinstance(obj, Mapping):
                out_dict: dict[object, object] = {}
                for k, v in obj.items():
                    if budget_exceeded:
                        return REDACTED, False
                    if isinstance(k, str):
                        clean_k: object = redact_secrets(k, secrets)
                    else:
                        clean_k, k_cyc = _walk(k, depth + 1)
                        saw_cycle = saw_cycle or k_cyc
                    sensitive = isinstance(k, str) and _is_sensitive_object_key(k)
                    if sensitive and v is not None:
                        out_dict[clean_k] = REDACTED
                    else:
                        clean_v, v_cyc = _walk(v, depth + 1)
                        saw_cycle = saw_cycle or v_cyc
                        out_dict[clean_k] = clean_v
                res = out_dict
            elif isinstance(obj, list):
                out_list: list[object] = []
                for item in obj:
                    if budget_exceeded:
                        return REDACTED, False
                    iv, icyc = _walk(item, depth + 1)
                    saw_cycle = saw_cycle or icyc
                    out_list.append(iv)
                res = out_list
            elif isinstance(obj, tuple):
                out_items: list[object] = []
                for item in obj:
                    if budget_exceeded:
                        return REDACTED, False
                    iv, icyc = _walk(item, depth + 1)
                    saw_cycle = saw_cycle or icyc
                    out_items.append(iv)
                res = tuple(out_items)
            elif isinstance(obj, set):
                out_set: set[object] = set()
                for item in obj:
                    if budget_exceeded:
                        return REDACTED, False
                    iv, icyc = _walk(item, depth + 1)
                    saw_cycle = saw_cycle or icyc
                    out_set.add(iv)
                res = out_set
            elif isinstance(obj, frozenset):
                out_fset: list[object] = []
                for item in obj:
                    if budget_exceeded:
                        return REDACTED, False
                    iv, icyc = _walk(item, depth + 1)
                    saw_cycle = saw_cycle or icyc
                    out_fset.append(iv)
                res = frozenset(out_fset)
            else:
                res = redact_secrets(str(obj), secrets)

            if budget_exceeded:
                return REDACTED, False
            if not saw_cycle:
                memo[mkey] = res
            return res, saw_cycle
        finally:
            active.discard(oid)

    result, _ = _walk(value, 0)
    return REDACTED if budget_exceeded else result


class PaymosRedactor:
    """Reusable secret-scrubbing facade bound to optional explicit secret material."""

    def __init__(self, extra_secrets: Sequence[str] = ()) -> None:
        self._secrets: tuple[str, ...] = tuple(
            s for s in extra_secrets if isinstance(s, str) and len(s) >= MIN_EXPLICIT_SECRET_LENGTH
        )

    def _merge_secrets(self, secrets: Sequence[str]) -> tuple[str, ...]:
        if not secrets:
            return self._secrets
        if not self._secrets:
            return tuple(secrets)
        return self._secrets + tuple(secrets)

    def redact_secrets(self, text: str, secrets: Sequence[str] = ()) -> str:
        return redact_secrets(text, self._merge_secrets(secrets))

    def redact_object(
        self,
        value: object,
        secrets: Sequence[str] = (),
        *,
        max_depth: int = MAX_REDACT_OBJECT_DEPTH,
        max_nodes: int = MAX_REDACT_OBJECT_NODES,
    ) -> object:
        return redact_object(
            value,
            self._merge_secrets(secrets),
            max_depth=max_depth,
            max_nodes=max_nodes,
        )

    def sanitize_for_display(self, text: str, secrets: Sequence[str] = ()) -> str:
        return sanitize_for_display(text, self._merge_secrets(secrets))

    def scrub_control_chars(self, text: str) -> str:
        return scrub_control_chars(text)

    def redact_header_value(self, header_name: str, header_value: str, secrets: Sequence[str] = ()) -> str:
        return redact_header_value(header_name, header_value, self._merge_secrets(secrets))

    def redact_and_truncate(self, text: str, max_length: int, secrets: Sequence[str] = ()) -> str:
        return redact_and_truncate(text, max_length, self._merge_secrets(secrets))

    @staticmethod
    def mask_key(api_key: str) -> str:
        return mask_key(api_key)

    def __repr__(self) -> str:
        return f"PaymosRedactor(configured_secrets={len(self._secrets)})"
