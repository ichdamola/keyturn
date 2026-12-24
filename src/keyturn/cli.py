"""Command line entry point: ``keyturn serve | verify-diary | eval``."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

import keyturn


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="keyturn")
    parser.add_argument("--version", action="version", version=keyturn.__version__)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    build_parser().parse_args(argv)
    return 0
