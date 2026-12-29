"""Command-line interface entrypoint for proton-cage."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from proton_cage import __version__
from proton_cage.doctor import HostProbe, SystemHostProbe, format_report, run_doctor
from proton_cage.runner import format_probe_result, run_ephemeral_proton, run_sandbox_probe
from proton_cage.sandbox import DisplayMode, SandboxError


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

    probe_parser = subparsers.add_parser(
        "probe",
        help="Run a live in-sandbox security self-test verifying host isolation.",
    )
    probe_parser.add_argument(
        "--net",
        action="store_true",
        help="Enable network inside the probe to verify opt-in networking works.",
    )

    test_run = subparsers.add_parser(
        "test-run",
        help="Run a Windows .exe (or --cmd-smoke) inside an ephemeral sandboxed Proton prefix.",
    )
    test_run.add_argument(
        "exe",
        nargs="?",
        type=Path,
        help="Path to a Windows .exe to run (parent directory is mounted read-only).",
    )
    test_run.add_argument(
        "--cmd-smoke",
        action="store_true",
        help="Run Wine's built-in cmd.exe smoke test without needing an external .exe.",
    )
    test_run.add_argument(
        "--proton",
        default=None,
        help="Specific Steam Proton build name (defaults to Proton - Experimental).",
    )
    test_run.add_argument(
        "--net",
        action="store_true",
        help="Allow network access for this ephemeral run (offline by default).",
    )
    test_run.add_argument(
        "--display",
        choices=[DisplayMode.WAYLAND.value, DisplayMode.COMPAT.value, DisplayMode.NONE.value],
        default=DisplayMode.WAYLAND.value,
        help="Display isolation strategy (default: wayland).",
    )
    test_run.add_argument(
        "exe_args",
        nargs=argparse.REMAINDER,
        help="Optional arguments passed to the Windows executable (prefix with --).",
    )
    return parser


def main(argv: Sequence[str] | None = None, *, probe: HostProbe | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "doctor":
        report = run_doctor(probe or SystemHostProbe())
        print(format_report(report))
        return 0 if report.ok else 1

    if args.command == "probe":
        result = run_sandbox_probe(allow_network=args.net)
        print(format_probe_result(result))
        return 0 if result.ok else 1

    if args.command == "test-run":
        extra_args = list(args.exe_args)
        if extra_args and extra_args[0] == "--":
            extra_args = extra_args[1:]
        try:
            return run_ephemeral_proton(
                exe_path=args.exe,
                cmd_smoke=args.cmd_smoke,
                proton_name=args.proton,
                allow_network=args.net,
                display_mode=DisplayMode(args.display),
                extra_args=extra_args,
            )
        except (ValueError, FileNotFoundError, RuntimeError, SandboxError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
