"""Command line entry point for claustra."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone

from . import __version__
from .report import render_html, render_json, render_text
from .scanner import SEVERITY_ORDER, scan

FAIL_ON_CHOICES = ("none", "info", "low", "medium", "high")


def _parse_headers(raw_headers: list[str] | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw in raw_headers or []:
        if ":" not in raw:
            raise ValueError(f"invalid --header value (expected 'Name: value'): {raw}")
        name, value = raw.split(":", 1)
        name = name.strip()
        if not name:
            raise ValueError(f"invalid --header value: {raw}")
        headers[name] = value.strip()
    return headers


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="claustra",
        description="Local CORS policy audit with an interactive HTML report. Use only on origins you own or are authorized to test.",
    )
    parser.add_argument("targets", nargs="+", metavar="URL", help="Target URL(s) to audit")
    parser.add_argument("--html", metavar="PATH", help="Write a self-contained interactive HTML report")
    parser.add_argument("--json", action="store_true", help="Print the JSON report to stdout instead of text")
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="none",
        help="Exit 1 when a finding at or above this severity is present (default: none)",
    )
    parser.add_argument("--timeout", type=float, default=5.0, metavar="SECONDS", help="Per-request timeout (default 5)")
    parser.add_argument("--origin", action="append", default=[], metavar="ORIGIN", help="Extra Origin header value to probe (repeatable)")
    parser.add_argument("--header", action="append", default=[], metavar="'Name: value'", help="Extra request header (repeatable)")
    parser.add_argument("--no-preflight", action="store_true", help="Skip the OPTIONS preflight probe")
    parser.add_argument("--note", help="Optional note shown at the top of the HTML report")
    parser.add_argument("--version", action="version", version=f"claustra {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    try:
        headers = _parse_headers(args.header)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        results = scan(
            args.targets,
            timeout=args.timeout,
            extra_origins=args.origin,
            headers=headers,
            preflight=not args.no_preflight,
        )
    except Exception as exc:  # noqa: BLE001 - surface unexpected failures as exit 2
        print(f"claustra: {exc}", file=sys.stderr)
        return 2

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    if args.json:
        print(render_json(results, generated_at))
    else:
        sys.stdout.write(render_text(results, generated_at))
    if args.html:
        try:
            with open(args.html, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(render_html(results, generated_at, note=args.note))
        except OSError as exc:
            print(f"claustra: cannot write HTML report: {exc}", file=sys.stderr)
            return 2
        if not args.json:
            print(f"HTML report: {args.html}")

    if any(result.error for result in results):
        return 2
    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[args.fail_on]
        for result in results:
            for finding in result.findings:
                if SEVERITY_ORDER.get(finding.severity, 0) >= threshold:
                    return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
