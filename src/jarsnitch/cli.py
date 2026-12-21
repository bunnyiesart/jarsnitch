"""JarSnitch command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import report as report_mod
from .scanner import scan


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jarsnitch",
        description="Static-first malware triage for untrusted Minecraft mod jars. "
        "Inspects, never executes.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="statically triage a .jar and print a verdict")
    scan_cmd.add_argument("path", type=Path, help="path to the .jar to scan")
    scan_cmd.add_argument("--json", action="store_true", help="emit a JSON report to stdout")
    scan_cmd.add_argument(
        "--rules", type=Path, metavar="DIR", help="override the bundled YARA rules directory"
    )
    scan_cmd.add_argument(
        "--max-depth",
        type=int,
        default=3,
        metavar="N",
        help="recursion depth for nested jars (default: 3)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if not args.path.is_file():
        print(f"jarsnitch: not a file: {args.path}", file=sys.stderr)
        return 2

    result = scan(args.path, rules_dir=args.rules, max_depth=args.max_depth)
    renderer = report_mod.render_json if args.json else report_mod.render_human
    print(renderer(result))
    return int(result.verdict)


if __name__ == "__main__":
    raise SystemExit(main())
