"""Command line entry point: ``keyturn serve | verify-diary | eval``."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

import keyturn
from keyturn.diary import Diary


def _verify_diary(args: argparse.Namespace) -> int:
    try:
        result = Diary.verify(args.path)
    except OSError as exc:
        print(f"cannot read {args.path}: {exc.strerror}")
        return 1
    if result.ok:
        print(f"OK: {result.records} records")
        return 0
    print(f"BAD: line {result.first_bad_line}: {result.problem}")
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="keyturn")
    parser.add_argument("--version", action="version", version=keyturn.__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    verify = commands.add_parser("verify-diary", help="check a diary's hash chain")
    verify.add_argument("path")
    verify.set_defaults(run=_verify_diary)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.run(args)
