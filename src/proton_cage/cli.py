"""Command-line interface entrypoint for proton-cage."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from proton_cage import __version__
from proton_cage.doctor import HostProbe, SystemHostProbe, format_report, run_doctor


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="proton-cage",
        description="Lightweight bubblewrap sandbox runner for Steam Proton on Ubuntu.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser(
        "doctor",
        help="Check host sandboxing, Steam Proton, and optional vault dependencies.",
    )
    return parser


def main(argv: Sequence[str] | None = None, *, probe: HostProbe | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "doctor":
        report = run_doctor(probe or SystemHostProbe())
        print(format_report(report))
        return 0 if report.ok else 1

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
