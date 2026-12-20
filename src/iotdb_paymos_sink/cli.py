"""Zero-dependency CLI entrypoint (``iotdb-paymos-sink``) for Apache IoTDB Paymos telemetry.

Security invariants:
- Secrets are strictly read from environment variables ONLY (``PAYMOS_WEBHOOK_SECRET``,
  ``PAYMOS_WEBHOOK_PREVIOUS_SECRET``, ``PAYMOS_API_KEY``, ``PAYMOS_API_SECRET``,
  ``IOTDB_PASSWORD``, ``IOTDB_BEARER_TOKEN``) — NEVER accepted as CLI arguments where they
  would leak into process listings (``ps``) or shell history.
- ``_SanitizingArgumentParser`` scrubs all argparse error messages through ``PaymosRedactor``
  so unrecognized secret flags/arguments are never echoed to stderr.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn

from ._version import __version__
from .catalog import API_BASE_URL, DEFAULT_WEBHOOK_TOLERANCE_SECONDS
from .client import PaymosClient
from .problem import PaymosError
from .redactor import PaymosRedactor
from .server import DEFAULT_READ_TIMEOUT_SECONDS, DEFAULT_WEBHOOK_PATH, PaymosIoTDBWebhookServer
from .sink import PaymosIoTDBRestSink
from .tablet import (
    DEFAULT_IOTDB_DATABASE,
    DEFAULT_MAX_BATCH_ROWS,
    DEFAULT_MAX_PAYLOAD_BYTES,
    PaymosIoTDBTabletBuilder,
    describe_iotdb_schemas,
)
from .webhook import verify_and_parse_webhook

__all__ = ("build_parser", "main")

_SECRET_ENV_VARS: tuple[str, ...] = (
    "PAYMOS_WEBHOOK_SECRET",
    "PAYMOS_WEBHOOK_PREVIOUS_SECRET",
    "PAYMOS_API_KEY",
    "PAYMOS_API_SECRET",
    "IOTDB_PASSWORD",
    "IOTDB_BEARER_TOKEN",
)


def _env_secrets() -> tuple[str, ...]:
    return tuple(val for name in _SECRET_ENV_VARS if (val := os.environ.get(name)))


def _print_error(message: str, *, secrets: Sequence[str] = ()) -> None:
    merged = tuple(secrets) + _env_secrets()
    redactor = PaymosRedactor(merged)
    safe = redactor.sanitize_for_display(message)
    sys.stderr.write(safe + "\n")


class _SanitizingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass that scrubs every error message through ``PaymosRedactor``."""

    def error(self, message: str) -> NoReturn:
        redactor = PaymosRedactor(_env_secrets())
        safe_usage = redactor.sanitize_for_display(self.format_usage().strip())
        safe_msg = redactor.sanitize_for_display(message)
        sys.stderr.write(f"{safe_usage}\n{self.prog}: error: {safe_msg}\n")
        self.exit(2)


def build_parser() -> argparse.ArgumentParser:
    parser = _SanitizingArgumentParser(
        prog="iotdb-paymos-sink",
        description="Apache IoTDB 1.3+ / 2.0+ time-series telemetry sink for Paymos Merchant API v1.",
    )
    parser.add_argument("--version", action="version", version=f"iotdb-paymos-sink {__version__}")

    sub = parser.add_subparsers(
        dest="command",
        required=True,
        parser_class=_SanitizingArgumentParser,
    )

    # 1. schema
    p_schema = sub.add_parser("schema", help="Print canonical Apache IoTDB telemetry device schemas.")
    p_schema.add_argument("--database", default=DEFAULT_IOTDB_DATABASE)
    p_schema.add_argument("--env", dest="environment", choices=("live", "sandbox"), default="live")
    p_schema.add_argument("--project-id", default="prj_example")

    # 2. verify-webhook (secrets read strictly from PAYMOS_WEBHOOK_SECRET / PAYMOS_WEBHOOK_PREVIOUS_SECRET)
    p_verify = sub.add_parser(
        "verify-webhook",
        help="Verify a Paymos webhook payload offline using PAYMOS_WEBHOOK_SECRET from environment.",
    )
    p_verify.add_argument("--payload-file", required=True, help="Path to raw webhook JSON payload file.")
    p_verify.add_argument("--signature", required=True, help="Value of the X-Webhook-Signature header.")
    p_verify.add_argument("--tolerance", type=int, default=DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
    p_verify.add_argument("--now", type=int, default=None, help="Optional Unix timestamp override for testing.")

    # 3. serve (secrets read strictly from environment variables)
    p_serve = sub.add_parser(
        "serve",
        help="Run the hardened HTTP/1.1 webhook-to-IoTDB telemetry receiver (secrets via env vars only).",
    )
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8088)
    p_serve.add_argument("--webhook-path", default=DEFAULT_WEBHOOK_PATH)
    p_serve.add_argument("--iotdb-url", default=None, help="IoTDB REST v2 origin (defaults to IOTDB_BASE_URL).")
    p_serve.add_argument("--iotdb-user", default=None, help="IoTDB Basic username (defaults to IOTDB_USERNAME).")
    p_serve.add_argument("--database", default=DEFAULT_IOTDB_DATABASE)
    p_serve.add_argument("--env", dest="environment", choices=("live", "sandbox"), default=None)
    p_serve.add_argument("--project-id", default=None)
    p_serve.add_argument("--allow-loopback-http", action="store_true", default=False)
    p_serve.add_argument("--read-timeout", type=float, default=DEFAULT_READ_TIMEOUT_SECONDS)
    p_serve.add_argument("--tolerance", type=int, default=DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
    p_serve.add_argument("--no-pos-events", action="store_true", default=False)

    # 4. backfill (secrets read strictly from environment variables)
    p_backfill = sub.add_parser(
        "backfill",
        help="Pull paginated Paymos records and flush IoTDB tablets (secrets via env vars only).",
    )
    p_backfill.add_argument("--kind", choices=("invoices", "channel-deposits"), required=True)
    p_backfill.add_argument("--project-id", required=True)
    p_backfill.add_argument("--iotdb-url", default=None, help="IoTDB REST v2 origin (defaults to IOTDB_BASE_URL).")
    p_backfill.add_argument("--iotdb-user", default=None)
    p_backfill.add_argument("--paymos-base-url", default=API_BASE_URL)
    p_backfill.add_argument("--allow-loopback-http", action="store_true", default=False)
    p_backfill.add_argument("--database", default=DEFAULT_IOTDB_DATABASE)
    p_backfill.add_argument("--limit", type=int, default=50)
    p_backfill.add_argument("--max-pages", type=int, default=10)
    p_backfill.add_argument("--confirmed-from", type=int, default=None)
    p_backfill.add_argument("--max-batch-rows", type=int, default=DEFAULT_MAX_BATCH_ROWS)
    p_backfill.add_argument("--max-payload-bytes", type=int, default=DEFAULT_MAX_PAYLOAD_BYTES)
    p_backfill.add_argument("--dry-run", action="store_true", default=False)

    return parser


def _cmd_schema(args: argparse.Namespace) -> int:
    desc = describe_iotdb_schemas(
        database=args.database,
        environment=args.environment,
        project_id=args.project_id,
    )
    sys.stdout.write(json.dumps(desc, indent=2) + "\n")
    return 0


def _cmd_verify_webhook(args: argparse.Namespace) -> int:
    secret = os.environ.get("PAYMOS_WEBHOOK_SECRET", "")
    prev_secret = os.environ.get("PAYMOS_WEBHOOK_PREVIOUS_SECRET")
    secrets_list = [s for s in (secret, prev_secret) if s]
    try:
        raw_bytes = Path(args.payload_file).read_bytes()
    except OSError:
        _print_error("Unable to read payload file.", secrets=secrets_list)
        return 2

    try:
        ev = verify_and_parse_webhook(
            raw_bytes,
            args.signature,
            secret,
            previous_secret=prev_secret,
            tolerance_seconds=args.tolerance,
            now_seconds=args.now,
        )
    except PaymosError as exc:
        _print_error(exc.problem.to_json(), secrets=secrets_list)
        return 1
    except ValueError:
        _print_error("Invalid webhook verification parameters.", secrets=secrets_list)
        return 1

    out = {
        "verified": True,
        "event_id": ev.event_id,
        "event_type": ev.event_type,
        "version": ev.version,
        "status": ev.status,
        "is_test": ev.is_test,
        "is_final": ev.is_final,
        "occurred_at": ev.occurred_at,
    }
    sys.stdout.write(json.dumps(out, separators=(",", ":")) + "\n")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    webhook_secret = os.environ.get("PAYMOS_WEBHOOK_SECRET", "")
    prev_secret = os.environ.get("PAYMOS_WEBHOOK_PREVIOUS_SECRET")
    iotdb_url = args.iotdb_url or os.environ.get("IOTDB_BASE_URL", "")
    iotdb_user = args.iotdb_user if args.iotdb_user is not None else os.environ.get("IOTDB_USERNAME")
    iotdb_pass = os.environ.get("IOTDB_PASSWORD")
    iotdb_token = os.environ.get("IOTDB_BEARER_TOKEN")
    secrets_list = [s for s in (webhook_secret, prev_secret, iotdb_pass, iotdb_token) if s]

    try:
        sink = PaymosIoTDBRestSink(
            iotdb_url,
            username=iotdb_user,
            password=iotdb_pass,
            bearer_token=iotdb_token,
            allow_loopback_http=args.allow_loopback_http,
        )
        server = PaymosIoTDBWebhookServer(
            webhook_secret=webhook_secret,
            previous_webhook_secret=prev_secret,
            sink=sink,
            host=args.host,
            port=args.port,
            environment=args.environment,
            database=args.database,
            default_project_id=args.project_id,
            webhook_path=args.webhook_path,
            tolerance_seconds=args.tolerance,
            read_timeout=args.read_timeout,
            emit_pos_events=not args.no_pos_events,
        )
    except (PaymosError, ValueError) as exc:
        msg = exc.problem.to_json() if isinstance(exc, PaymosError) else "Invalid server configuration."
        _print_error(msg, secrets=secrets_list)
        return 1

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


def _cmd_backfill(args: argparse.Namespace) -> int:
    api_key = os.environ.get("PAYMOS_API_KEY", "")
    api_secret = os.environ.get("PAYMOS_API_SECRET", "")
    iotdb_url = args.iotdb_url or os.environ.get("IOTDB_BASE_URL", "")
    iotdb_user = args.iotdb_user if args.iotdb_user is not None else os.environ.get("IOTDB_USERNAME")
    iotdb_pass = os.environ.get("IOTDB_PASSWORD")
    iotdb_token = os.environ.get("IOTDB_BEARER_TOKEN")
    secrets_list = [s for s in (api_key, api_secret, iotdb_pass, iotdb_token) if s]

    try:
        client = PaymosClient(
            api_key,
            api_secret,
            base_url=args.paymos_base_url,
            allow_loopback_http=args.allow_loopback_http,
        )
        env = "sandbox" if client.is_sandbox else "live"
        builder = PaymosIoTDBTabletBuilder(
            database=args.database,
            default_environment=env,
            default_project_id=args.project_id,
            max_batch_rows=args.max_batch_rows,
            max_payload_bytes=args.max_payload_bytes,
            redactor=PaymosRedactor(secrets_list),
        )
        if args.kind == "invoices":
            for item in client.iter_invoices(
                max_pages=args.max_pages,
                limit=args.limit,
                project_id=args.project_id,
            ):
                builder.add_invoice(item, is_test=client.is_sandbox, project_id=args.project_id)
        else:
            batch = client.fetch_deposit_feed_batch(
                limit=args.limit,
                project_id=args.project_id,
                confirmed_from=args.confirmed_from,
                max_pages=args.max_pages,
            )
            blocked_reason = batch.blocked.get("reason") if isinstance(batch.blocked, dict) else None
            for item in batch.items:
                builder.add_channel_deposit(
                    item,
                    is_test=client.is_sandbox,
                    project_id=args.project_id,
                    blocked_reason=blocked_reason,
                )

        tablets = builder.build_tablets()
        if args.dry_run:
            summary = {
                "dry_run": True,
                "tablets": len(tablets),
                "rows": sum(t.row_count for t in tablets),
                "devices": sorted({t.device for t in tablets}),
            }
            sys.stdout.write(json.dumps(summary, separators=(",", ":")) + "\n")
            return 0

        sink = PaymosIoTDBRestSink(
            iotdb_url,
            username=iotdb_user,
            password=iotdb_pass,
            bearer_token=iotdb_token,
            allow_loopback_http=args.allow_loopback_http,
        )
        results = sink.write_tablets(tablets)
        summary = {
            "dry_run": False,
            "tablets": len(results),
            "rows": sum(r.row_count for r in results),
            "devices": sorted({r.device for r in results}),
        }
        sys.stdout.write(json.dumps(summary, separators=(",", ":")) + "\n")
        return 0
    except (PaymosError, ValueError) as exc:
        msg = exc.problem.to_json() if isinstance(exc, PaymosError) else "Backfill failed."
        _print_error(msg, secrets=secrets_list)
        return 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "schema":
            return _cmd_schema(args)
        if args.command == "verify-webhook":
            return _cmd_verify_webhook(args)
        if args.command == "serve":
            return _cmd_serve(args)
        if args.command == "backfill":
            return _cmd_backfill(args)
        parser.error("Unknown command.")
        return 2
    except PaymosError as exc:
        _print_error(exc.problem.to_json())
        return 1
    except ValueError:
        _print_error("Invalid command input.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
