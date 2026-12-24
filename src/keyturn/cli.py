"""Command line entry point: ``keyturn serve | verify-diary | eval``."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

import uvicorn

import keyturn
from keyturn.connectors.replay import RecordingAlertSink, replay_engine
from keyturn.diary import Diary
from keyturn.engine import Engine
from keyturn.leases import LeaseStore
from keyturn.policy import load_policy
from keyturn.server import create_app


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


def _serve(args: argparse.Namespace) -> int:
    policy, diary = load_policy(args.policy), Diary(args.diary)
    if args.scenario:
        engine = replay_engine(json.loads(Path(args.scenario).read_text(encoding="utf-8")), policy, diary)
    else:
        print("No --scenario given: there are no witness sources, so nothing can be corroborated.")
        engine = Engine(policy, LeaseStore(), [], {}, RecordingAlertSink(), diary)
    uvicorn.run(create_app(engine), host=args.host, port=args.port)
    return 0


def _eval(args: argparse.Namespace) -> int:
    # The evaluation lives in the repository, not in the installed package.
    for root in (Path.cwd(), Path(__file__).resolve().parents[2]):
        if (root / "eval" / "run_eval.py").is_file():
            sys.path.insert(0, str(root))
            break
    else:
        print("run `keyturn eval` from a checkout of the keyturn repository")
        return 1
    from eval.run_eval import run

    return run(args.scenarios, args.policy, args.out)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="keyturn")
    parser.add_argument("--version", action="version", version=keyturn.__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    verify = commands.add_parser("verify-diary", help="check a diary's hash chain")
    verify.add_argument("path")
    verify.set_defaults(run=_verify_diary)

    serve = commands.add_parser("serve", help="run the HTTP API (development use, no authentication)")
    serve.add_argument("--policy", required=True, help="policy directory")
    serve.add_argument("--diary", required=True, help="diary file")
    serve.add_argument("--scenario", help="scenario file to replay as telemetry")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    serve.set_defaults(run=_serve)

    evaluate = commands.add_parser("eval", help="run the evaluation (needs the repository and the dev extras)")
    evaluate.add_argument("scenarios", help="folder of scenario files")
    evaluate.add_argument("--policy", required=True, help="policy directory")
    evaluate.add_argument("--out", required=True, help="folder for the results")
    evaluate.set_defaults(run=_eval)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.run(args)
