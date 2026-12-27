"""Thin CLI entrypoint for `aegis changes`."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from src.scanner.changes_scanner import exit_code_for_result, scan_changes


def _build_parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description=(
            "Compare a Git base commit against the current working tree using python-core-v1 "
            "and emit one structured JSON object to stdout."
        ),
    )
    parser.add_argument(
        "--repo",
        default=".",
        help="Path to the local Git working tree root (default: .).",
    )
    parser.add_argument(
        "--base",
        default="HEAD",
        help="Git base revision to compare against (default: HEAD).",
    )
    return parser


def _write_utf8_json(payload: str) -> None:
    text = payload + "\n"
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is not None:
        buffer.write(text.encode("utf-8"))
        buffer.flush()
    else:
        sys.stdout.write(text)
        sys.stdout.flush()


def run_changes_command(argv: Sequence[str], *, prog: str = "aegis changes") -> int:
    """Execute `aegis changes --repo ... --base ...` and return process exit code."""
    parser = _build_parser(prog)
    args = parser.parse_args(list(argv))
    result = scan_changes(repo=args.repo, base=args.base)
    _write_utf8_json(json.dumps(result, ensure_ascii=False, indent=2))
    return exit_code_for_result(result)


__all__ = ["run_changes_command"]
