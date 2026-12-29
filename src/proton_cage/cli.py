"""Command-line interface entrypoint for proton-cage."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from proton_cage import __version__
from proton_cage.config import (
    UninstallPolicy,
    default_data_root,
    load_global_config,
)
from proton_cage.doctor import HostProbe, SystemHostProbe, format_report, run_doctor
from proton_cage.registry import (
    CageRecord,
    CageRegistry,
    RegistryError,
    discover_executables,
    format_bytes,
)
from proton_cage.runner import (
    format_probe_result,
    run_cage,
    run_ephemeral_proton,
    run_sandbox_probe,
)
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
        nargs="*",
        help="Optional arguments passed to the Windows executable (prefix with --).",
    )

    create_parser = subparsers.add_parser(
        "create",
        help="Create a persistent isolated cage with an opaque on-disk ID.",
    )
    create_parser.add_argument("alias", help="Display name for the cage (renameable anytime).")
    create_parser.add_argument(
        "--from-dir",
        type=Path,
        default=None,
        help="Copy an existing portable Windows folder into the new cage's app/ directory.",
    )
    create_parser.add_argument(
        "--main-exe",
        default=None,
        help="Relative executable path inside the cage (e.g. app/Game.exe).",
    )
    create_net = create_parser.add_mutually_exclusive_group()
    create_net.add_argument(
        "--net",
        dest="network",
        action="store_true",
        default=None,
        help="Allow network access by default for this cage.",
    )
    create_net.add_argument(
        "--offline",
        dest="network",
        action="store_false",
        default=None,
        help="Block network access by default for this cage.",
    )
    create_parser.add_argument(
        "--proton",
        default=None,
        help="Pin a specific Steam Proton build name for this cage.",
    )
    create_parser.add_argument(
        "--display",
        choices=[DisplayMode.WAYLAND.value, DisplayMode.COMPAT.value, DisplayMode.NONE.value],
        default=None,
        help="Default display isolation mode for this cage.",
    )

    subparsers.add_parser("list", help="List all configured cages.")

    rename_parser = subparsers.add_parser(
        "rename",
        help="Rename a cage's display alias without moving its opaque directory.",
    )
    rename_parser.add_argument("cage", help="Current cage alias or opaque ID.")
    rename_parser.add_argument("new_alias", help="New display alias.")

    config_parser = subparsers.add_parser(
        "config",
        help="View or update a cage's saved defaults (network, Proton, display, main_exe).",
    )
    config_parser.add_argument("cage", help="Cage alias or opaque ID.")
    config_parser.add_argument(
        "--net",
        choices=["on", "off"],
        default=None,
        help="Set default network policy for this cage.",
    )
    proton_grp = config_parser.add_mutually_exclusive_group()
    proton_grp.add_argument("--proton", default=None, help="Pin a Steam Proton build.")
    proton_grp.add_argument(
        "--clear-proton",
        action="store_true",
        help="Reset Proton selection back to global/automatic default.",
    )
    config_parser.add_argument(
        "--display",
        choices=[DisplayMode.WAYLAND.value, DisplayMode.COMPAT.value, DisplayMode.NONE.value],
        default=None,
        help="Set default display isolation strategy.",
    )
    config_parser.add_argument(
        "--main-exe",
        default=None,
        help="Set the cage's default executable (relative path starting with app/ or prefix/).",
    )

    run_parser = subparsers.add_parser(
        "run",
        help="Launch a persistent cage inside its sandboxed Steam Proton environment.",
    )
    run_parser.add_argument("cage", help="Cage alias or opaque ID.")
    run_net = run_parser.add_mutually_exclusive_group()
    run_net.add_argument("--net", dest="network", action="store_true", default=None)
    run_net.add_argument("--offline", dest="network", action="store_false", default=None)
    run_parser.add_argument("--proton", default=None, help="One-off Steam Proton build override.")
    run_parser.add_argument(
        "--display",
        choices=[DisplayMode.WAYLAND.value, DisplayMode.COMPAT.value, DisplayMode.NONE.value],
        default=None,
        help="One-off display mode override.",
    )
    run_parser.add_argument(
        "--debug",
        action="store_true",
        help="Write a Proton debug log (steam-0.log) inside the cage's prefix/ directory.",
    )
    run_parser.add_argument(
        "exe_args",
        nargs="*",
        help="Optional arguments passed to the Windows executable (prefix with --).",
    )

    remove_parser = subparsers.add_parser(
        "remove",
        help="Transparently remove a cage, with optional save-file archival or complete wipe.",
    )
    remove_parser.add_argument("cage", help="Cage alias or opaque ID.")
    remove_mode = remove_parser.add_mutually_exclusive_group()
    remove_mode.add_argument(
        "--keep-saves",
        action="store_true",
        help="Archive detected save files inside proton-cage before deleting the cage.",
    )
    remove_mode.add_argument(
        "--wipe",
        action="store_true",
        help="Delete the entire cage directory without archiving saves.",
    )
    remove_parser.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="Skip interactive confirmation prompt.",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    probe: HostProbe | None = None,
    data_root: Path | None = None,
    input_fn: Callable[[str], str] = input,
    interactive: bool | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    root = data_root or default_data_root()
    global_cfg = load_global_config(root)
    registry = CageRegistry(cages_dir=root / "cages", archived_saves_dir=root / "archived-saves")
    is_tty = sys.stdin.isatty() if interactive is None else interactive

    if args.command == "doctor":
        report = run_doctor(probe or SystemHostProbe())
        print(format_report(report))
        return 0 if report.ok else 1

    if args.command == "probe":
        result = run_sandbox_probe(allow_network=args.net)
        print(format_probe_result(result))
        return 0 if result.ok else 1

    if args.command == "test-run":
        extra_args = _strip_remainder_separator(args.exe_args)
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

    try:
        if args.command == "create":
            return _handle_create(args, registry, global_cfg.default_display, input_fn, is_tty)
        if args.command == "list":
            return _handle_list(registry)
        if args.command == "rename":
            updated = registry.rename_cage(args.cage, args.new_alias)
            print(f"Renamed {updated.config.id} -> '{updated.config.alias}'")
            return 0
        if args.command == "config":
            return _handle_config(args, registry)
        if args.command == "run":
            cage = registry.get_cage(args.cage)
            extra_args = _strip_remainder_separator(args.exe_args)
            return run_cage(
                cage,
                global_config=global_cfg,
                network_override=args.network,
                proton_override=args.proton,
                display_override=DisplayMode(args.display) if args.display else None,
                debug_log=args.debug,
                extra_args=extra_args,
            )
        if args.command == "remove":
            return _handle_remove(
                args, registry, global_cfg.default_uninstall_policy, input_fn, is_tty
            )
    except (RegistryError, ValueError, FileNotFoundError, RuntimeError, SandboxError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    parser.print_help()
    return 2


def _handle_create(
    args: argparse.Namespace,
    registry: CageRegistry,
    default_display: DisplayMode,
    input_fn: Callable[[str], str],
    is_tty: bool,
) -> int:
    allow_network = args.network
    if allow_network is None:
        if is_tty:
            reply = input_fn(f"Allow network access by default for '{args.alias}'? [y/N]: ").strip()
            allow_network = reply.lower() in ("y", "yes")
        else:
            allow_network = False

    display = DisplayMode(args.display) if args.display else default_display
    record = registry.create_cage(
        args.alias,
        network=allow_network,
        proton=args.proton,
        display=display,
        main_exe=args.main_exe,
    )

    if args.from_dir is not None:
        registry.copy_dir_into_app(record, args.from_dir)
        if not record.config.main_exe:
            detected = discover_executables(record)
            chosen = _pick_executable(detected, input_fn, is_tty)
            if chosen:
                record = registry.update_config(record.config.id, main_exe=chosen)

    print(f"Created cage '{record.config.alias}' ({record.config.id})")
    print(f"  Path:    {record.root_dir}")
    print(f"  Network: {'on' if record.config.network else 'off'}")
    print(f"  Display: {record.config.display.value}")
    print(f"  MainEXE: {record.config.main_exe or '(not set yet)'}")
    return 0


def _handle_list(registry: CageRegistry) -> int:
    cages = registry.list_cages()
    if not cages:
        print("No cages configured yet. Create one with: proton-cage create <name>")
        return 0

    print(f"{'ALIAS':<22s} {'ID':<12s} {'NET':<5s} {'DISPLAY':<9s} {'PROTON':<22s} MAIN EXE")
    for record in cages:
        cfg = record.config
        net = "on" if cfg.network else "off"
        proton = cfg.proton or "(auto)"
        exe = cfg.main_exe or "(unset)"
        print(
            f"{cfg.alias:<22s} {cfg.id:<12s} {net:<5s} {cfg.display.value:<9s} {proton:<22s} {exe}"
        )
    return 0


def _handle_config(args: argparse.Namespace, registry: CageRegistry) -> int:
    has_updates = any(
        [
            args.net is not None,
            args.proton is not None,
            args.clear_proton,
            args.display is not None,
            args.main_exe is not None,
        ]
    )
    if has_updates:
        record = registry.update_config(
            args.cage,
            network=(args.net == "on") if args.net is not None else None,
            proton=args.proton,
            clear_proton=args.clear_proton,
            display=DisplayMode(args.display) if args.display else None,
            main_exe=args.main_exe,
        )
    else:
        record = registry.get_cage(args.cage)

    _print_cage_details(record)
    return 0


def _handle_remove(
    args: argparse.Namespace,
    registry: CageRegistry,
    default_policy: UninstallPolicy,
    input_fn: Callable[[str], str],
    is_tty: bool,
) -> int:
    preview = registry.inspect_removal(args.cage)
    cfg = preview.cage.config

    print(f"Removal preview for '{cfg.alias}' ({cfg.id}):")
    print(f"  Directory: {preview.cage.root_dir}")
    print(f"  Disk size: {format_bytes(preview.total_bytes)}")
    if preview.save_candidates:
        print("  Detected save locations:")
        for save_path in preview.save_candidates:
            rel = save_path.relative_to(preview.cage.root_dir).as_posix()
            print(f"    - {rel}")
    else:
        print("  Detected save locations: none")

    keep_saves: bool
    if args.keep_saves:
        keep_saves = True
        if not args.yes and is_tty:
            confirm = input_fn("Archive saves and delete cage directory? [y/N]: ").strip().lower()
            if confirm not in ("y", "yes"):
                print("Cancelled.")
                return 0
    elif args.wipe:
        keep_saves = False
        if not args.yes and is_tty:
            confirm = input_fn("Permanently wipe entire cage directory? [y/N]: ").strip().lower()
            if confirm not in ("y", "yes"):
                print("Cancelled.")
                return 0
    elif default_policy == UninstallPolicy.KEEP_SAVES and args.yes:
        keep_saves = True
    elif default_policy == UninstallPolicy.WIPE and args.yes:
        keep_saves = False
    else:
        if not is_tty:
            raise ValueError("Non-interactive remove requires --keep-saves or --wipe with --yes.")
        if preview.save_candidates:
            print("")
            print("Choose removal mode:")
            print(f"  [1] Archive saves to {registry.archived_saves_dir} and delete cage")
            print("  [2] Complete wipe (delete cage and saves permanently)")
            print("  [q] Cancel")
            choice = input_fn("Selection [1/2/q]: ").strip().lower()
            if choice == "1":
                keep_saves = True
            elif choice == "2":
                keep_saves = False
            else:
                print("Cancelled.")
                return 0
        else:
            confirm = input_fn("Permanently delete this cage directory? [y/N]: ").strip().lower()
            if confirm not in ("y", "yes"):
                print("Cancelled.")
                return 0
            keep_saves = False

    archived = registry.remove_cage(cfg.id, keep_saves=keep_saves)
    if archived is not None:
        print(f"Archived saves -> {archived}")
    print(f"Removed cage '{cfg.alias}' ({cfg.id}).")
    return 0


def _pick_executable(
    candidates: Sequence[str],
    input_fn: Callable[[str], str],
    is_tty: bool,
) -> str | None:
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]
    if not is_tty:
        return candidates[0]

    print("Detected executables inside cage:")
    for idx, rel in enumerate(candidates, start=1):
        print(f"  [{idx}] {rel}")
    choice = input_fn(f"Select main executable [1-{len(candidates)}, or Enter to skip]: ").strip()
    if not choice:
        return None
    if choice.isdigit():
        num = int(choice)
        if 1 <= num <= len(candidates):
            return candidates[num - 1]
    return None


def _print_cage_details(record: CageRecord) -> None:
    cfg = record.config
    print(f"Cage '{cfg.alias}' ({cfg.id}):")
    print(f"  Directory:  {record.root_dir}")
    print(f"  Main EXE:   {cfg.main_exe or '(unset)'}")
    print(f"  Network:    {'on' if cfg.network else 'off'}")
    print(f"  Display:    {cfg.display.value}")
    print(f"  Proton:     {cfg.proton or '(auto)'}")
    print(f"  Saves Path: {cfg.saves_path or '(auto)'}")
    print(f"  Created:    {cfg.created_at}")


def _strip_remainder_separator(args: Sequence[str]) -> list[str]:
    result = list(args)
    if result and result[0] == "--":
        return result[1:]
    return result


if __name__ == "__main__":
    raise SystemExit(main())
