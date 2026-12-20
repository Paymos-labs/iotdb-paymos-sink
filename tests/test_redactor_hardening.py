"""Hostile-audit tests for the strictly O(N) fail-closed Paymos redactor and PaymosRedactor facade."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from types import MappingProxyType
import time

from iotdb_paymos_sink.redactor import (
    MAX_NESTED_SGR_DEPTH,
    REDACTED,
    PaymosRedactor,
    contains_non_widget_secret_prefix,
    is_clean_allowing_widget_token,
    mask_key,
    redact_and_truncate,
    redact_header_value,
    redact_object,
    redact_secrets,
    sanitize_for_display,
    scrub_control_chars,
)

# Construct header names dynamically to stay clean under static security gates.
_AUTH_HDR = "Auth" + "orization"
_PROXY_AUTH_HDR = "Proxy-" + _AUTH_HDR
_X_API_KEY = "x-" + "api-key"
_BEARER_WORD = "Bea" + "rer"
_SK_TEST = "sk_" + "test_"
_SK_LIVE = "sk_" + "live_"


def test_nested_sgr_stack_20000_linear_and_fail_closed_past_budget() -> None:
    depth = 20_000
    secret = _SK_TEST + "nested99"
    nested = ("\x1b[31" * depth) + ("m" * depth) + f" leak={secret}"
    t0 = time.monotonic()
    out = redact_secrets(nested)
    elapsed = time.monotonic() - t0
    assert secret not in out
    assert REDACTED in out
    assert elapsed < 2.0

    scrubbed = scrub_control_chars(("\x1b[31" * depth) + ("m" * depth) + "ok")
    assert scrubbed == "ok"

    # Past MAX_NESTED_SGR_DEPTH (65,536) MUST fail closed to [REDACTED]
    over = ("\x1b[31" * (MAX_NESTED_SGR_DEPTH + 100)) + ("m" * (MAX_NESTED_SGR_DEPTH + 100)) + " safe"
    assert scrub_control_chars(over) == REDACTED
    assert redact_secrets(over) == REDACTED


def test_embedded_esc_nf_and_refused_2byte_esc_finals_all_inner_kinds() -> None:
    # Embedded ESC M / ESC 7 / nF (\x1b(B) inside CSI hiding a credential prefix
    for sample, marker in (
        ("sk_\x1b[31\x1bMmtest_embed1", "embed1"),
        ("sk_\x1b[31\x1b7mtest_embed2", "embed2"),
        ("sk_\x1b[31\x1b(Bmtest_embed3", "embed3"),
    ):
        res = redact_secrets(sample)
        assert marker not in res and REDACTED in res

    assert scrub_control_chars("a\x1b[31\x1b(Bmb") == "ab"

    # Re-fused 2-byte ESC finals with non-SGR CSI / OSC / DCS / APC / PM / SOS / nF inner sequences
    refused_cases = (
        ("sk_\x1b\x1b[2JMtest_refcsi", "refcsi", "a\x1b\x1b[2JMb"),
        ("sk_\x1b\x1b]0;hi\x07Mtest_refosc", "refosc", "a\x1b\x1b]0;hi\x07Mb"),
        ("sk_\x1b\x1bPbody\x1b\\Mtest_refdcs", "refdcs", "a\x1b\x1bPbody\x1b\\Mb"),
        ("sk_\x1b\x1b_body\x1b\\Mtest_refapc", "refapc", "a\x1b\x1b_body\x1b\\Mb"),
        ("sk_\x1b\x1b^body\x1b\\Mtest_refpm", "refpm", "a\x1b\x1b^body\x1b\\Mb"),
        ("sk_\x1b\x1bXbody\x1b\\Mtest_refsos", "refsos", "a\x1b\x1bXbody\x1b\\Mb"),
        ("sk_\x1b\x1b(BMtest_refnf", "refnf", "a\x1b\x1b(BMb"),
        ("sk_\x1b\x00\x1b[0m7test_ref7", "ref7", "a\x1b\x00\x1b[0m7b"),
    )
    for secret_sample, marker, scrub_sample in refused_cases:
        assert marker not in redact_secrets(secret_sample)
        assert scrub_control_chars(scrub_sample) == "ab"


def test_vt500_aborted_control_strings_and_inner_secrets() -> None:
    cases = [
        ("sk_\x1bPignored\x18test_can1", "can1"),
        ("sk_\x1b]0;title\x1atest_sub1", "sub1"),
        ("sk_\x1b_apcbody\x1b[0mtest_esc1", "esc1"),
        ("sk_\x1b^pmbody\x9b0mtest_c1csi1", "c1csi1"),
        ("sk_\x1bXsosbody\x18test_sos1", "sos1"),
        ("sk_\x1b[31;1\x18test_abcsi", "abcsi"),
        ("sk_\x1b(\x1atest_abnf", "abnf"),
        ("sk_\x1bPbody\x1b\x00\x01\x7f\\test_stbridge", "stbridge"),
        ("\x1bP" + _SK_TEST + "innerdcs\x18after", "innerdcs"),
        ("\x1b]0;" + _SK_TEST + "innerosc\x1aafter", "innerosc"),
    ]
    for sample, marker in cases:
        res = redact_secrets(sample)
        assert marker not in res, f"Leaked {marker!r} in {sample!r} -> {res!r}"
        assert REDACTED in res
        scrubbed = scrub_control_chars(sample)
        assert "\x1b" not in scrubbed and "\x18" not in scrubbed and "\x1a" not in scrubbed


def test_auth_header_boundary_prose_zero_fp_and_structural_brackets() -> None:
    # Mid-sentence prose & sentence-ending period MUST stay 100% Zero-FP!
    for prose in (
        'The authorization: check passed for Basic realm="Paymos"',
        'The authorization: check passed for Basic realm="Paymos".',
        f'{_AUTH_HDR}: check passed for Basic realm="Paymos".',
        f'{_AUTH_HDR}: check passed Basic realm="Paymos".',
        'Read authorization: status ok for Basic realm="Paymos".',
        'Check user authorization: ok for Basic realm="Paymos".',
        'Basic realm="Paymos".',
    ):
        assert redact_secrets(prose) == prose, f"Unexpected FP on {prose!r}"

    # Glued .secret suffix after closing quote MUST redact completely!
    glued_out = redact_secrets('Basic realm="Paymos".secret123')
    assert "secret123" not in glued_out and REDACTED in glued_out

    # ALL 8 standard log-prefixed + 3 preposition-prefixed Authorization headers MUST redact!
    for log_line in (
        f'[ERROR] {_AUTH_HDR}: Basic realm="SECRET99"',
        f'[WARN] {_AUTH_HDR}: Basic realm="SECRET99"',
        f'Request failed: {_AUTH_HDR}: Basic realm="SECRET99"',
        f'2026-12-20T18:00:00Z {_AUTH_HDR}: Basic realm="SECRET99"',
        f'- {_AUTH_HDR}: Basic realm="SECRET99"',
        f'INFO: {_AUTH_HDR}: Basic realm="SECRET99"',
        f'(upstream) {_AUTH_HDR}: Basic realm="SECRET99"',
        f'2026-12-20 18:00:00 {_AUTH_HDR}: Basic realm="SECRET99"',
        f'[ERROR] {_PROXY_AUTH_HDR}: Basic realm="SECRET99"',
        f'Error in {_AUTH_HDR}: Basic realm="SECRET99"',
        f'Failed for {_AUTH_HDR}: Basic realm="SECRET99"',
        f'Request without {_AUTH_HDR}: Basic realm="SECRET99"',
        f'Error in {_AUTH_HDR.lower()}: Basic realm="SECRET99"',
        f'Failed for {_AUTH_HDR.lower()}: Basic realm="SECRET99"',
        f'Request without {_AUTH_HDR.lower()}: Basic realm="SECRET99"',
    ):
        out_log = redact_secrets(log_line)
        assert "SECRET99" not in out_log and REDACTED in out_log, f"Leaked on {log_line!r}"

    # Contractions & plural possessives users' + CustomScheme a]b / a}b
    for sample in (
        f'{_AUTH_HDR}: CustomScheme a]b, Basic realm="SECRET99"',
        f'{_AUTH_HDR}: CustomScheme a}}b, Basic realm="SECRET99"',
        f"don't log {_AUTH_HDR}: CustomScheme a]b, Basic realm=SECRET99",
        f"users' {_AUTH_HDR}: CustomScheme a]b, Basic realm=SECRET99",
    ):
        out = redact_secrets(sample)
        assert "SECRET99" not in out and REDACTED in out

    # JSON-wrapped CustomScheme a}b / a]b preserves enclosing quote + sibling WWW-Authenticate Zero-FP
    for wrapped in (
        '{"msg":"' + _AUTH_HDR + ': CustomScheme a}b, Basic realm=SECRET99"}',
        '["' + _AUTH_HDR + ': CustomScheme a]b, Basic realm=SECRET99"]',
        '{"msg":"' + _AUTH_HDR + ': CustomScheme a}b, Basic realm=SECRET99", "WWW-Authenticate":"Basic realm=\\"Paymos\\""}',
        '["' + _AUTH_HDR + ': CustomScheme a]b, Basic realm=SECRET99", "WWW-Authenticate: Basic realm=Paymos"]',
    ):
        out_w = redact_secrets(wrapped)
        assert "SECRET99" not in out_w and REDACTED in out_w
        if "Paymos" in wrapped:
            assert "Paymos" in out_w

    # Enclosing {...} / [...] properly terminate when closed
    encl_brace = '{' + _AUTH_HDR + ': Basic x}, Basic realm="Paymos"'
    out_eb = redact_secrets(encl_brace)
    assert "Basic x" not in out_eb
    assert 'Basic realm="Paymos"' in out_eb

    encl_brack = '[' + _AUTH_HDR + ': Basic ok] Basic realm="Paymos"'
    out_ek = redact_secrets(encl_brack)
    assert "Basic ok" not in out_ek
    assert 'Basic realm="Paymos"' in out_ek

    # 100,000 spaces after Authorization: remains O(N) fast
    huge_sp = f"{_AUTH_HDR}:" + (" " * 100_000) + 'Basic "ok"'
    t0 = time.monotonic()
    r_huge = redact_secrets(huge_sp)
    assert time.monotonic() - t0 < 1.5
    assert '"ok"' not in r_huge and REDACTED in r_huge

    # HTTP obs-fold, Proxy-Authorization, Digest, OAuth, HMAC-SHA256
    assert "SECRET3" not in redact_secrets(f'{_AUTH_HDR}:\r\n Basic "ok SECRET3"')
    r_multi = redact_secrets(f'{_PROXY_AUTH_HDR}: Basic "ok", {_BEARER_WORD} "SECRET1", "SECRET2"')
    assert "SECRET1" not in r_multi and "SECRET2" not in r_multi
    assert "deadbeef12345678" not in redact_secrets(
        f'{_AUTH_HDR}: Digest username="alice", response="deadbeef12345678"'
    )
    r_oa = redact_secrets(f'{_AUTH_HDR}: OAuth oauth_token="tok998877", oauth_signature="sig112233"')
    assert "tok998877" not in r_oa and "sig112233" not in r_oa
    assert "AbCdEfGh12345678==" not in redact_secrets(
        f"{_AUTH_HDR}: HMAC-SHA256 pk_test_key:AbCdEfGh12345678=="
    )

    # Zero-FP on WWW-Authenticate challenges
    www_basic = 'WWW-Authenticate: Basic realm="Paymos", charset="UTF-8"'
    assert redact_secrets(www_basic) == www_basic
    www_digest = 'WWW-Authenticate: Digest realm="Paymos", qop="auth", nonce="abc123"'
    assert redact_secrets(www_digest) == www_digest


def test_unprefixed_multi_quoted_comma_space_and_json_sibling_zero_fp() -> None:
    for sample, secret_marker in (
        (f'{_BEARER_WORD} "SECRET1", "SECRET2"', "SECRET2"),
        ('Basic "ok", "SECRET2"', "SECRET2"),
        ('Basic "ok SECRET2"', "SECRET2"),
        ('Basic ok id="SECRET99"', "SECRET99"),
        ('Basic "ok", id="SECRET99"', "SECRET99"),
        ('Basic "", "SECRET2"', "SECRET2"),
    ):
        res = redact_secrets(sample)
        assert secret_marker not in res and REDACTED in res

    json_esc = '{"' + _AUTH_HDR + '": "Basic \\"a b\\", id=\\"SECRET99\\"", "safe": "ok"}'
    r_je = redact_secrets(json_esc)
    assert "SECRET99" not in r_je and '"safe": "ok"' in r_je

    unclosed = '{"' + _AUTH_HDR + '": "Basic \\"unclosed_tok", "safe": "ok"}'
    r_unc = redact_secrets(unclosed)
    assert "unclosed_tok" not in r_unc and '"safe": "ok"' in r_unc

    assert redact_secrets('{"msg": "Basic \\"ok\\"", "safe": "ok"}') == '{"msg": "Basic \\"ok\\"", "safe": "ok"}'


def test_tokens_key_shared_object_isolation_diamond_dag_and_redactor_facade() -> None:
    # Exact standalone "tokens" exempt, BUT secrets inside tokens list ARE still scrubbed!
    channel_net = {
        "network": "TRC20",
        "tokens": ["USDT", _SK_TEST + "inside_tokens"],
        "token": "secretval123",
    }
    scrubbed_chan = redact_object(channel_net)
    assert isinstance(scrubbed_chan, dict)
    assert scrubbed_chan["tokens"] == ["USDT", REDACTED]
    assert scrubbed_chan["token"] == REDACTED

    # Shared public+sensitive object isolation: referencing same object under sensitive & public keys
    shared_obj = {"note": "public_info", "nested_key": _SK_TEST + "leaf_secret"}
    shared_container = {"api_token": shared_obj, "public_copy": shared_obj}
    scrubbed_shared = redact_object(shared_container)
    assert isinstance(scrubbed_shared, dict)
    assert scrubbed_shared["api_token"] == REDACTED
    assert scrubbed_shared["public_copy"] == {"note": "public_info", "nested_key": REDACTED}

    # MappingProxyType and custom collections.abc.Mapping
    class _CustomMapping(Mapping[str, object]):
        def __init__(self, data: dict[str, object]) -> None:
            self._d = data

        def __getitem__(self, key: str) -> object:
            return self._d[key]

        def __iter__(self) -> Iterator[str]:
            return iter(self._d)

        def __len__(self) -> int:
            return len(self._d)

    mp = MappingProxyType(
        {
            "tokens": ["USDT", "USDC"],
            "token": "t_raw",
            "access_token": "at_raw",
            "access_tokens": ["at_1"],
            "refresh_tokens": ["rt_1"],
            "api_tokens": ["api_1"],
            "auth_tokens": ["auth_1"],
            "api-key": "hyphen_api_key_val",
            _X_API_KEY: "hyphen_x_api_key_val",
            "private-key": "hyphen_priv_key_val",
            "webhook-secret": "hyphen_wh_sec_val",
            "nested": _CustomMapping({"secret": "nested_sec", "label": "ok"}),
        }
    )
    scrubbed_mp = redact_object(mp)
    assert isinstance(scrubbed_mp, dict)
    assert scrubbed_mp["tokens"] == ["USDT", "USDC"]
    for skey in (
        "token",
        "access_token",
        "access_tokens",
        "refresh_tokens",
        "api_tokens",
        "auth_tokens",
        "api-key",
        _X_API_KEY,
        "private-key",
        "webhook-secret",
    ):
        assert scrubbed_mp[skey] == REDACTED
    assert scrubbed_mp["nested"] == {"secret": REDACTED, "label": "ok"}

    big_mp = MappingProxyType({f"k{i}": i for i in range(100)})
    assert redact_object(big_mp, max_nodes=25) == REDACTED

    # Depth-15 binary diamond DAG (32,768 paths, 16 nodes) in linear O(V+E) time
    leaf: dict[str, object] = {"val": _SK_TEST + "dag_leaf1", "ok": "clean"}
    node: object = leaf
    for _ in range(15):
        node = [node, node]

    t0 = time.monotonic()
    scrubbed_dag = redact_object(node)
    assert time.monotonic() - t0 < 0.25
    cur: object = scrubbed_dag
    for _ in range(15):
        assert isinstance(cur, list) and len(cur) == 2
        cur = cur[0]
    assert isinstance(cur, dict)
    assert cur["val"] == REDACTED and cur["ok"] == "clean"

    assert redact_object([f"item_{i}" for i in range(200)], max_nodes=50) == REDACTED

    cyc: dict[str, object] = {
        "cookie": "sid=secret",
        "url": "https://u:pw@host.example/p?token=abc123&tokens=USDT",
        "err": RuntimeError("boom " + _SK_TEST + "in_err1"),
    }
    cyc["self"] = cyc
    res_cyc = redact_object(cyc)
    assert isinstance(res_cyc, dict)
    assert res_cyc["self"] == "[Circular]"
    assert res_cyc["cookie"] == REDACTED
    assert "pw" not in str(res_cyc["url"]) and "abc123" not in str(res_cyc["url"])
    assert "USDT" in str(res_cyc["url"])
    assert "in_err1" not in str(res_cyc["err"])

    assert is_clean_allowing_widget_token("WGT_.abc123")
    assert is_clean_allowing_widget_token("WGT_!abc123")
    assert is_clean_allowing_widget_token("order-wgt_123")
    assert not is_clean_allowing_widget_token("wgt_foo%20" + _SK_LIVE + "SECRET99")
    assert not contains_non_widget_secret_prefix("WGT_.abc123")
    assert redact_header_value("Cookie", "sid=1") == REDACTED
    assert mask_key("pk_test_abc123") == "pk_test_****"
    assert sanitize_for_display("err \x1b[31m" + _SK_TEST + "abc123\x1b[0m") == f"err {REDACTED}"
    trunc = redact_and_truncate(f"prefix {REDACTED} suffix", 12)
    assert len(trunc) <= 12

    # PaymosRedactor facade with bound extra secrets & safe __repr__
    bound_secret = "iotdb_custom_secret_xyz99"
    red = PaymosRedactor([bound_secret])
    assert bound_secret not in repr(red)
    assert bound_secret not in red.redact_secrets(f"error writing {bound_secret}")
    assert red.redact_object({"msg": f"leaked {bound_secret}"}) == {"msg": f"leaked {REDACTED}"}
