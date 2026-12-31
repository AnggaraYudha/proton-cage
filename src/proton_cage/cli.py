"""Command-line interface entrypoint for proton-cage."""

from __future__ import annotations

import argparse
import getpass
import os
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from proton_cage import __version__
from proton_cage.config import (
    GlobalConfig,
    UninstallPolicy,
    VaultAuthMode,
    default_data_root,
    load_global_config,
)
from proton_cage.doctor import HostProbe, SystemHostProbe, format_report, run_doctor
from proton_cage.importer import (
    ArchivePasswordRequired,
    ArchiveVolumeSet,
    ImportErrorBase,
    detect_installer_payload_dir,
    diff_new_exes,
    discover_archive_in_dir,
    extract_archive_sandboxed,
    find_nested_archive,
    format_archive_report,
    inspect_archive,
    looks_like_installer_exe,
    resolve_archive_volumes,
    snapshot_prefix_exes,
)
from proton_cage.registry import (
    CageRecord,
    CageRegistry,
    RegistryError,
    discover_executables,
    export_cage_app,
    format_bytes,
    move_cage,
)
from proton_cage.runner import (
    CommandExecutor,
    exec_in_cage,
    format_probe_result,
    run_cage,
    run_ephemeral_proton,
    run_sandbox_probe,
)
from proton_cage.sandbox import DisplayMode, SandboxError
from proton_cage.saves import (
    SaveError,
    create_checkpoint,
    delete_checkpoint,
    format_save_report,
    inspect_saves,
    list_checkpoints,
    open_saves_shell,
    restore_checkpoint,
)
from proton_cage.uninstall import run_interactive_self_uninstall
from proton_cage.vault import VaultError, VaultManager, default_runtime_dir

_DISPLAY_CHOICES = [mode.value for mode in DisplayMode]

_GROUPED_COMMANDS_HELP = """
command groups:
  Diagnostics & Quick Testing:
    doctor              Check host sandboxing, Steam Proton, and optional dependencies
    probe               Run a live in-sandbox security self-test verifying host isolation
    test-run            Run a Windows .exe (or --cmd-smoke) in a temporary Proton sandbox

  Cage Management:
    create              Create a persistent isolated cage with an opaque on-disk ID
    list                List configured cages (pass --locked / -L for hidden vault cages)
    rename              Rename a cage's display alias without moving its directory
    config              View or update saved cage defaults (network, Proton, display, main_exe)
    move                Move a cage between normal storage and the encrypted vault
    export              Export a cage's app/ files with normal names to a folder or .zip
    remove              Preview disk usage/saves, then archive saves or wipe the cage

  Importing, Installing & Running:
    import              Preview single/multi-part archive (.zip/.7z/.rar/.iso/.001) or dir & unpack
    install             Run an installer (optional --mount-ro) and auto-detect new .exe files
    exec                Run any .exe (redistributables, patchers, tools) inside a cage
    run                 Launch a cage's main .exe (supports --detach / -d)

  Saves & Checkpoints:
    saves               Auto-discover save folders & recent files, or pin saves_path
    checkpoint          Save, list, restore (with rolling pre-restore), or delete snapshots
    open-saves          Open a shell at the cage's save folder (auto-locks vault on exit)

  Encrypted Vault & Uninstall:
    vault               Manage the gocryptfs vault (init, status, list, lock, set-auth, passwd)
    self-uninstall      Transparently uninstall proton-cage (CLI only, export + wipe, or wipe)

Run 'proton-cage <command> --help' for command-specific options.
Pass --locked (-L) on cage, installer, and save commands to operate inside the encrypted vault.
"""


class _RootArgumentParser(argparse.ArgumentParser):
    """Top-level parser rendering grouped subcommands instead of a flat list."""

    def format_help(self) -> str:
        formatter = self._get_formatter()
        formatter.add_usage(self.usage, self._actions, self._mutually_exclusive_groups)
        formatter.add_text(self.description)
        for group in self._action_groups:
            if group.title == "positional arguments":
                continue
            formatter.start_section(group.title)
            formatter.add_text(group.description)
            formatter.add_arguments(group._group_actions)
            formatter.end_section()
        return formatter.format_help() + _GROUPED_COMMANDS_HELP


def build_parser() -> argparse.ArgumentParser:
    parser = _RootArgumentParser(
        prog="proton-cage",
        description="Lightweight bubblewrap sandbox runner for Steam Proton on Ubuntu.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
        metavar="<command>",
        parser_class=argparse.ArgumentParser,
    )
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
        choices=_DISPLAY_CHOICES,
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
        choices=_DISPLAY_CHOICES,
        default=None,
        help="Default display isolation mode for this cage.",
    )
    _add_locked_flag(create_parser)

    list_parser = subparsers.add_parser("list", help="List configured cages.")
    _add_locked_flag(list_parser)

    rename_parser = subparsers.add_parser(
        "rename",
        help="Rename a cage's display alias without moving its opaque directory.",
    )
    rename_parser.add_argument("cage", help="Current cage alias or opaque ID.")
    rename_parser.add_argument("new_alias", help="New display alias.")
    _add_locked_flag(rename_parser)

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
        choices=_DISPLAY_CHOICES,
        default=None,
        help="Set default display isolation strategy.",
    )
    config_parser.add_argument(
        "--main-exe",
        default=None,
        help="Set the cage's default executable (relative path starting with app/ or prefix/).",
    )
    _add_locked_flag(config_parser)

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
        choices=_DISPLAY_CHOICES,
        default=None,
        help="One-off display mode override.",
    )
    run_parser.add_argument(
        "--debug",
        action="store_true",
        help="Write a Proton debug log (steam-0.log) inside the cage's prefix/ directory.",
    )
    run_parser.add_argument(
        "--detach",
        "-d",
        action="store_true",
        help=(
            "Detach into a background supervisor so you can close the terminal (still auto-locks)."
        ),
    )
    _add_locked_flag(run_parser)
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
    _add_locked_flag(remove_parser)

    import_parser = subparsers.add_parser(
        "import",
        help=(
            "Inspect and extract a single/multi-part archive (.zip/.7z/.rar/.iso/.001) "
            "or directory inside a sandboxed cage."
        ),
    )
    import_parser.add_argument(
        "source",
        type=Path,
        help="Path to an archive (or any multi-part volume) or directory.",
    )
    import_parser.add_argument(
        "--name",
        default=None,
        help="Alias for the new cage (defaults to archive/folder name).",
    )
    import_net = import_parser.add_mutually_exclusive_group()
    import_net.add_argument("--net", dest="network", action="store_true", default=None)
    import_net.add_argument("--offline", dest="network", action="store_false", default=None)
    import_parser.add_argument("--proton", default=None, help="Pin a Steam Proton build.")
    import_parser.add_argument(
        "--display",
        choices=_DISPLAY_CHOICES,
        default=None,
        help="Default display isolation mode for this cage.",
    )
    import_parser.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="Proceed with extraction without prompting after preview.",
    )
    _add_locked_flag(import_parser)

    install_parser = subparsers.add_parser(
        "install",
        help="Run a Windows installer inside a cage and auto-detect newly installed .exe files.",
    )
    install_parser.add_argument("cage", help="Target cage alias or opaque ID.")
    install_parser.add_argument(
        "installer_exe",
        help="Cage-relative path (app/setup.exe) or host path to setup.exe.",
    )
    install_parser.add_argument(
        "--mount-ro",
        type=Path,
        default=None,
        help="Mount a host installer directory read-only at /cage/installer (avoids copying).",
    )
    install_net = install_parser.add_mutually_exclusive_group()
    install_net.add_argument("--net", dest="network", action="store_true", default=None)
    install_net.add_argument("--offline", dest="network", action="store_false", default=None)
    install_parser.add_argument("--proton", default=None, help="One-off Proton build override.")
    install_parser.add_argument(
        "--display",
        choices=_DISPLAY_CHOICES,
        default=None,
    )
    install_parser.add_argument("--debug", action="store_true", help="Write Proton debug log.")
    _add_locked_flag(install_parser)
    install_parser.add_argument("exe_args", nargs="*", help="Args passed to installer (after --).")

    exec_parser = subparsers.add_parser(
        "exec",
        help="Run any .exe (redistributable, patcher, config tool, uninstaller) inside a cage.",
    )
    exec_parser.add_argument("cage", help="Target cage alias or opaque ID.")
    exec_parser.add_argument(
        "exe",
        help="Cage-relative path (app/... or prefix/...) or host path to an .exe.",
    )
    exec_parser.add_argument(
        "--mount-ro",
        type=Path,
        default=None,
        help="Optional host directory mounted read-only at /cage/installer.",
    )
    exec_net = exec_parser.add_mutually_exclusive_group()
    exec_net.add_argument("--net", dest="network", action="store_true", default=None)
    exec_net.add_argument("--offline", dest="network", action="store_false", default=None)
    exec_parser.add_argument("--proton", default=None, help="One-off Proton build override.")
    exec_parser.add_argument(
        "--display",
        choices=_DISPLAY_CHOICES,
        default=None,
    )
    exec_parser.add_argument("--debug", action="store_true", help="Write Proton debug log.")
    _add_locked_flag(exec_parser)
    exec_parser.add_argument("exe_args", nargs="*", help="Args passed to executable (after --).")

    vault_parser = subparsers.add_parser(
        "vault",
        help=(
            "Manage the optional encrypted gocryptfs vault "
            "(init, status, list, lock, set-auth, passwd)."
        ),
    )
    vault_sub = vault_parser.add_subparsers(dest="vault_command", required=True)
    vault_init_p = vault_sub.add_parser(
        "init",
        help="Initialize encrypted vault.enc/ (keyring or custom passphrase).",
    )
    vault_init_p.add_argument(
        "--auth",
        choices=[VaultAuthMode.KEYRING.value, VaultAuthMode.CUSTOM.value],
        default=VaultAuthMode.KEYRING.value,
        help="Authentication mode: keyring (Ubuntu password, default) or custom passphrase.",
    )
    vault_sub.add_parser("status", help="Show vault initialization, auth mode, and mount state.")
    vault_sub.add_parser("list", help="Authenticate, list hidden vault cages, and auto-lock.")
    vault_sub.add_parser("lock", help="Explicitly unmount/lock the vault if currently mounted.")
    vault_auth_p = vault_sub.add_parser(
        "set-auth",
        help="Switch vault authentication between Ubuntu keyring and a custom passphrase.",
    )
    vault_auth_p.add_argument(
        "mode",
        choices=[VaultAuthMode.KEYRING.value, VaultAuthMode.CUSTOM.value],
        help="Target authentication mode.",
    )
    vault_sub.add_parser(
        "passwd",
        help="Change the custom vault passphrase (when vault auth mode is 'custom').",
    )

    move_parser = subparsers.add_parser(
        "move",
        help="Move an entire cage (app, prefix, saves, checkpoints) into or out of the vault.",
    )
    move_parser.add_argument("cage", help="Cage alias or opaque ID.")
    move_dir = move_parser.add_mutually_exclusive_group(required=True)
    move_dir.add_argument(
        "--to-normal",
        action="store_true",
        help="Move a hidden vault cage out into normal unencrypted storage.",
    )
    move_dir.add_argument(
        "--to-vault",
        action="store_true",
        help="Move a normal cage into the encrypted hidden vault.",
    )

    export_parser = subparsers.add_parser(
        "export",
        help="Export a cage's app/ files with normal filenames to a directory or .zip archive.",
    )
    export_parser.add_argument("cage", help="Cage alias or opaque ID.")
    export_parser.add_argument(
        "destination",
        type=Path,
        help="Output directory path or .zip file path (must not already exist).",
    )
    _add_locked_flag(export_parser)

    saves_parser = subparsers.add_parser(
        "saves",
        help="Auto-discover save locations inside a cage (or pin a custom saves_path).",
    )
    saves_parser.add_argument("cage", help="Cage alias or opaque ID.")
    saves_parser.add_argument(
        "--pin",
        default=None,
        help="Pin a cage-relative save path (starting with app/ or prefix/) in cage.toml.",
    )
    _add_locked_flag(saves_parser)

    cp_parser = subparsers.add_parser(
        "checkpoint",
        help="Save, list, or restore in-cage save-file checkpoints (encrypted for locked cages).",
    )
    cp_sub = cp_parser.add_subparsers(dest="cp_command", required=True)

    cp_save = cp_sub.add_parser("save", help="Snapshot save files into <cage>/checkpoints/.")
    cp_save.add_argument("cage", help="Cage alias or opaque ID.")
    cp_save.add_argument("label", nargs="?", default=None, help="Optional checkpoint label.")
    _add_locked_flag(cp_save)

    cp_list = cp_sub.add_parser("list", help="List saved checkpoints for a cage.")
    cp_list.add_argument("cage", help="Cage alias or opaque ID.")
    _add_locked_flag(cp_list)

    cp_restore = cp_sub.add_parser("restore", help="Restore a saved checkpoint back into the cage.")
    cp_restore.add_argument("cage", help="Cage alias or opaque ID.")
    cp_restore.add_argument(
        "target",
        nargs="?",
        default="latest",
        help="Checkpoint name, label, or 'latest' (default: latest).",
    )
    cp_restore.add_argument(
        "--no-backup",
        action="store_true",
        help="Skip updating the rolling pre-restore safety backup before restoring.",
    )
    _add_locked_flag(cp_restore)

    cp_delete = cp_sub.add_parser("delete", help="Delete a saved checkpoint by name or label.")
    cp_delete.add_argument("cage", help="Cage alias or opaque ID.")
    cp_delete.add_argument("target", help="Checkpoint name or label to remove.")
    _add_locked_flag(cp_delete)

    open_saves_parser = subparsers.add_parser(
        "open-saves",
        help="Open an interactive shell at the cage's save directory (auto-locks on exit).",
    )
    open_saves_parser.add_argument("cage", help="Cage alias or opaque ID.")
    _add_locked_flag(open_saves_parser)

    self_uninstall = subparsers.add_parser(
        "self-uninstall",
        help="Transparently uninstall proton-cage (CLI only, export saves + wipe, or full wipe).",
    )
    self_uninstall.add_argument(
        "--mode",
        choices=["cli-only", "export-and-wipe", "wipe"],
        default=None,
        help="Uninstall mode (prompts interactively if omitted).",
    )
    self_uninstall.add_argument(
        "--export-dir",
        type=Path,
        default=None,
        help="Destination folder for archived saves when using --mode export-and-wipe.",
    )
    self_uninstall.add_argument("--yes", "-y", action="store_true", help="Skip confirmation.")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    probe: HostProbe | None = None,
    data_root: Path | None = None,
    input_fn: Callable[[str], str] = input,
    password_fn: Callable[[str], str] = getpass.getpass,
    interactive: bool | None = None,
    executor: CommandExecutor | None = None,
    vault_manager: VaultManager | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    root = data_root or default_data_root()
    global_cfg = load_global_config(root)
    normal_registry = CageRegistry(
        cages_dir=root / "cages", archived_saves_dir=root / "archived-saves"
    )
    vault = vault_manager or VaultManager(root)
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
        if args.command == "vault":
            return _handle_vault(args, vault)
        if args.command == "move":
            return _handle_move(args, normal_registry, vault)
        if args.command == "self-uninstall":
            return run_interactive_self_uninstall(
                data_root=root,
                runtime_dir=default_runtime_dir(),
                mode=args.mode,
                export_dir=args.export_dir,
                yes=args.yes,
                input_fn=input_fn,
                is_tty=is_tty,
                vault_manager=vault,
            )

        locked = bool(getattr(args, "locked", False))
        with _open_registry(locked, normal_registry, vault) as registry:
            if args.command == "create":
                return _handle_create(args, registry, global_cfg.default_display, input_fn, is_tty)
            if args.command == "list":
                return _handle_list(registry, locked=locked)
            if args.command == "rename":
                updated = registry.rename_cage(args.cage, args.new_alias)
                print(f"Renamed {updated.config.id} -> '{updated.config.alias}'")
                return 0
            if args.command == "config":
                return _handle_config(args, registry)
            if args.command == "run":
                cage = registry.get_cage(args.cage)
                extra_args = _strip_remainder_separator(args.exe_args)
                if args.detach:
                    return _handle_detached_run(
                        args, cage, global_cfg, extra_args, locked=locked, executor=executor
                    )
                return run_cage(
                    cage,
                    global_config=global_cfg,
                    network_override=args.network,
                    proton_override=args.proton,
                    display_override=DisplayMode(args.display) if args.display else None,
                    debug_log=args.debug,
                    extra_args=extra_args,
                    executor=executor,
                )
            if args.command == "remove":
                return _handle_remove(
                    args, registry, global_cfg.default_uninstall_policy, input_fn, is_tty
                )
            if args.command == "import":
                return _handle_import(
                    args,
                    registry,
                    global_cfg.default_display,
                    input_fn,
                    password_fn,
                    is_tty,
                    executor,
                )
            if args.command == "install":
                return _handle_install(args, registry, global_cfg, input_fn, is_tty, executor)
            if args.command == "exec":
                cage = registry.get_cage(args.cage)
                extra_args = _strip_remainder_separator(args.exe_args)
                return exec_in_cage(
                    cage,
                    args.exe,
                    mount_ro_dir=args.mount_ro,
                    global_config=global_cfg,
                    network_override=args.network,
                    proton_override=args.proton,
                    display_override=DisplayMode(args.display) if args.display else None,
                    debug_log=args.debug,
                    extra_args=extra_args,
                    executor=executor,
                )
            if args.command == "saves":
                return _handle_saves(args, registry)
            if args.command == "checkpoint":
                return _handle_checkpoint(args, registry)
            if args.command == "open-saves":
                cage = registry.get_cage(args.cage)
                return open_saves_shell(cage, locked=locked)
            if args.command == "export":
                cage = registry.get_cage(args.cage)
                exported = export_cage_app(cage, args.destination)
                print(f"Exported '{cage.config.alias}' app/ -> {exported}")
                return 0
    except (
        RegistryError,
        ImportErrorBase,
        VaultError,
        SaveError,
        ValueError,
        FileNotFoundError,
        RuntimeError,
        SandboxError,
    ) as exc:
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


def _handle_list(registry: CageRegistry, *, locked: bool = False) -> int:
    cages = registry.list_cages()
    if not cages:
        if locked:
            print("No cages in encrypted vault. Add one with: proton-cage create <name> --locked")
        else:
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


def _add_locked_flag(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--locked",
        "-L",
        action="store_true",
        help="Operate inside the encrypted hidden vault (authenticates and auto-locks on exit).",
    )


@contextmanager
def _open_registry(
    locked: bool,
    normal_registry: CageRegistry,
    vault: VaultManager,
) -> Iterator[CageRegistry]:
    if not locked:
        yield normal_registry
        return
    with vault.unlocked() as vault_registry:
        yield vault_registry


def _handle_vault(args: argparse.Namespace, vault: VaultManager) -> int:
    if args.vault_command == "init":
        mode = VaultAuthMode(args.auth)
        st = vault.init_vault(auth_mode=mode)
        print("Initialized encrypted vault.")
        print(f"  Cipher dir: {st.cipher_dir}")
        print(f"  Mount dir:  {st.mount_dir} (ephemeral tmpfs, auto-locked on exit)")
        auth_desc = (
            "Ubuntu Login Keyring (tracks Ubuntu password changes)"
            if st.auth_mode == VaultAuthMode.KEYRING
            else "custom proton-cage passphrase (no keyring entry)"
        )
        print(f"  Auth mode:  {st.auth_mode.value} ({auth_desc})")
        return 0

    if args.vault_command == "status":
        st = vault.status()
        if st.mount_broken:
            state = "STALE/CRASHED FUSE MOUNT (run 'proton-cage vault lock' or any -L command)"
        elif st.mounted:
            state = "UNLOCKED (mounted)"
        elif st.initialized:
            state = "LOCKED"
        else:
            state = "NOT INIT"
        print(f"Vault status: {state}")
        print(f"  Auth mode:  {st.auth_mode.value}")
        print(f"  Cipher dir: {st.cipher_dir}")
        print(f"  Mount dir:  {st.mount_dir}")
        return 0

    if args.vault_command == "lock":
        was_mounted = vault.lock()
        print("Vault locked and unmounted." if was_mounted else "Vault is already locked.")
        return 0

    if args.vault_command == "list":
        with vault.unlocked() as vault_registry:
            return _handle_list(vault_registry, locked=True)

    if args.vault_command == "set-auth":
        target = VaultAuthMode(args.mode)
        before = vault.status().auth_mode
        st = vault.set_auth_mode(target)
        if before == st.auth_mode:
            print(f"Vault is already using '{st.auth_mode.value}' auth mode.")
        elif st.auth_mode == VaultAuthMode.CUSTOM:
            print("Switched vault to 'custom' passphrase mode (cleared Ubuntu Keyring entry).")
        else:
            print("Switched vault to 'keyring' mode (key stored in Ubuntu Login Keyring).")
        return 0

    if args.vault_command == "passwd":
        vault.change_custom_password()
        print("Updated custom vault passphrase.")
        return 0

    return 2


def _handle_move(
    args: argparse.Namespace,
    normal_registry: CageRegistry,
    vault: VaultManager,
) -> int:
    with vault.unlocked() as vault_registry:
        if args.to_normal:
            moved = move_cage(vault_registry, normal_registry, args.cage)
            print(
                f"Moved '{moved.config.alias}' ({moved.config.id}) out of vault -> {moved.root_dir}"
            )
        else:
            moved = move_cage(normal_registry, vault_registry, args.cage)
            print(
                f"Moved '{moved.config.alias}' ({moved.config.id}) into encrypted vault "
                "(auto-locking on exit)."
            )
    return 0


def _handle_saves(args: argparse.Namespace, registry: CageRegistry) -> int:
    if args.pin:
        updated = registry.update_config(args.cage, saves_path=args.pin)
        print(f"Pinned saves_path for '{updated.config.alias}' -> {updated.config.saves_path}")
        return 0
    cage = registry.get_cage(args.cage)
    report = inspect_saves(cage)
    print(format_save_report(report))
    return 0


def _handle_checkpoint(args: argparse.Namespace, registry: CageRegistry) -> int:
    cage = registry.get_cage(args.cage)
    if args.cp_command == "save":
        info = create_checkpoint(cage, label=args.label)
        print(f"Saved checkpoint '{info.name}' for '{cage.config.alias}'")
        print(f"  Label: {info.label}")
        print(f"  Files: {info.file_count} ({format_bytes(info.total_bytes)})")
        return 0

    if args.cp_command == "list":
        items = list_checkpoints(cage)
        if not items:
            print(f"No checkpoints saved for '{cage.config.alias}'.")
            return 0
        print(f"{'NAME':<32s} {'LABEL':<18s} {'FILES':<7s} {'SIZE':<10s} CREATED")
        for cp in items:
            print(
                f"{cp.name:<32s} {cp.label:<18s} {cp.file_count:<7d} "
                f"{format_bytes(cp.total_bytes):<10s} {cp.created_at}"
            )
        return 0

    if args.cp_command == "restore":
        restored, backup = restore_checkpoint(cage, args.target, create_backup=not args.no_backup)
        if backup is not None:
            print(
                f"Updated rolling safety backup '{backup.name}' "
                f"({backup.file_count} files, {format_bytes(backup.total_bytes)})."
            )
        print(
            f"Restored checkpoint '{restored.name}' ({restored.file_count} files) "
            f"into '{cage.config.alias}'."
        )
        return 0

    if args.cp_command == "delete":
        deleted = delete_checkpoint(cage, args.target)
        print(f"Deleted checkpoint '{deleted.name}' from '{cage.config.alias}'.")
        return 0

    return 2


def _handle_detached_run(
    args: argparse.Namespace,
    cage: CageRecord,
    global_cfg: GlobalConfig,
    extra_args: list[str],
    *,
    locked: bool,
    executor: CommandExecutor | None,
) -> int:
    if not cage.config.main_exe:
        raise ValueError(f"Cage '{cage.config.alias}' has no main_exe configured.")

    log_path = cage.prefix_dir / "detached.log"
    if not locked:
        cmd: list[str] = [sys.executable, "-m", "proton_cage.cli", "run", cage.config.id]
        if args.network is True:
            cmd.append("--net")
        elif args.network is False:
            cmd.append("--offline")
        if args.proton:
            cmd.extend(["--proton", args.proton])
        if args.display:
            cmd.extend(["--display", args.display])
        if args.debug:
            cmd.append("--debug")
        if extra_args:
            cmd.extend(["--", *extra_args])

        with open(log_path, "wb") as log_fh:
            proc = subprocess.Popen(
                cmd,
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
            )
        print(f"Detached '{cage.config.alias}' (PID {proc.pid}). Log: {log_path}")
        return 0

    # For locked cages, fork after vault authentication so the detached child retains ownership
    # of the VaultManager context manager and auto-locks once the game exits.
    pid = os.fork()
    if pid > 0:
        print(
            f"Detached locked cage '{cage.config.alias}' (PID {pid}); "
            f"vault will auto-lock when it exits. Log: {log_path}"
        )
        os._exit(0)

    os.setsid()
    devnull_fd = os.open(os.devnull, os.O_RDONLY)
    log_fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.dup2(devnull_fd, 0)
    os.dup2(log_fd, 1)
    os.dup2(log_fd, 2)
    os.close(devnull_fd)
    os.close(log_fd)

    return run_cage(
        cage,
        global_config=global_cfg,
        network_override=args.network,
        proton_override=args.proton,
        display_override=DisplayMode(args.display) if args.display else None,
        debug_log=args.debug,
        extra_args=extra_args,
        executor=executor,
    )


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


def _handle_import(
    args: argparse.Namespace,
    registry: CageRegistry,
    default_display: DisplayMode,
    input_fn: Callable[[str], str],
    password_fn: Callable[[str], str],
    is_tty: bool,
    executor: CommandExecutor | None,
) -> int:
    source = args.source.expanduser().resolve()
    if not source.exists():
        raise FileNotFoundError(f"Source path not found: {source}")

    volume_set: ArchiveVolumeSet | None = None
    if source.is_file():
        volume_set = resolve_archive_volumes(source)
    else:
        volume_set = discover_archive_in_dir(source)
        if volume_set is not None:
            print(
                f"Detected {volume_set.archive_format} archive in '{source.name}' "
                f"({volume_set.volume_count} volume(s))."
            )

    alias = args.name or (volume_set.base_name if volume_set else source.name)

    if volume_set is None and source.is_dir():
        payload = detect_installer_payload_dir(source)
        if payload is not None:
            setup_exe, bin_bytes = payload
            locked_flag = " --locked" if getattr(args, "locked", False) else ""
            print(
                f"Notice: '{source.name}' looks like a multi-part installer folder "
                f"({format_bytes(bin_bytes)} of .bin payload files)."
            )
            print("Copying it into app/ duplicates disk space. Recommended zero-copy workflow:")
            print(
                f'  proton-cage create "{alias}"{locked_flag} && '
                f'proton-cage install "{alias}" "{setup_exe}" '
                f'--mount-ro "{source}"{locked_flag}'
            )
            if not args.yes and is_tty:
                proceed = input_fn("Copy installer directory into cage anyway? [y/N]: ").strip()
                if proceed.lower() not in ("y", "yes"):
                    print("Cancelled.")
                    return 0

    archive_report = None
    archive_password: str | None = None
    if volume_set is not None:
        try:
            archive_report = inspect_archive(volume_set.entry_file, volume_set=volume_set)
        except ArchivePasswordRequired:
            if not is_tty:
                raise
            archive_password = password_fn("Archive password: ")
            archive_report = inspect_archive(
                volume_set.entry_file,
                volume_set=volume_set,
                password=archive_password,
            )

        print(format_archive_report(archive_report))
        if archive_report.has_warnings:
            raise ImportErrorBase(
                "Aborted import because suspicious paths/symlinks were detected in the archive."
            )
        if not args.yes and is_tty:
            proceed = input_fn(
                f"Proceed with sandboxed extraction into new cage '{alias}'? [Y/n]: "
            ).strip()
            if proceed.lower() in ("n", "no"):
                print("Cancelled.")
                return 0
        if archive_report.encrypted and archive_password is None:
            if not is_tty:
                raise ArchivePasswordRequired(
                    "Archive is password-protected; run interactively to enter password."
                )
            archive_password = password_fn("Archive password (for extraction): ")

    allow_network = args.network
    if allow_network is None:
        if is_tty:
            reply = input_fn(f"Allow network access by default for '{alias}'? [y/N]: ").strip()
            allow_network = reply.lower() in ("y", "yes")
        else:
            allow_network = False

    display = DisplayMode(args.display) if args.display else default_display
    record = registry.create_cage(
        alias,
        network=allow_network,
        proton=args.proton,
        display=display,
    )

    try:
        if volume_set is not None:
            extract_archive_sandboxed(
                volume_set.entry_file,
                record.app_dir,
                report=archive_report,
                password=archive_password,
                executor=executor,
            )
        else:
            registry.copy_dir_into_app(record, source)
    except BaseException:
        # Roll back partial cage creation if extraction/copy fails or is interrupted.
        shutil.rmtree(record.root_dir, ignore_errors=True)
        raise

    detected = discover_executables(record)
    if not detected:
        nested = find_nested_archive(record.app_dir)
        if nested is not None:
            print(
                f"No .exe found yet, but a nested archive was extracted: "
                f"{nested.entry_file.relative_to(record.root_dir).as_posix()}"
            )
            extract_nested = args.yes
            if not args.yes and is_tty:
                reply = input_fn(
                    f"Extract nested {nested.archive_format} inside sandbox too? [Y/n]: "
                ).strip()
                extract_nested = reply.lower() not in ("n", "no")
            if extract_nested:
                nested_report = inspect_archive(nested.entry_file, volume_set=nested)
                print(format_archive_report(nested_report))
                extract_archive_sandboxed(
                    nested.entry_file,
                    record.app_dir,
                    report=nested_report,
                    executor=executor,
                )
                for vol in nested.volumes:
                    vol.unlink(missing_ok=True)
                detected = discover_executables(record)

    installers = [exe for exe in detected if looks_like_installer_exe(exe)]
    if installers and len(installers) == len(detected):
        locked_flag = " --locked" if getattr(args, "locked", False) else ""
        print(f"Imported installer cage '{record.config.alias}' ({record.config.id}).")
        print(f"Next step: proton-cage install {record.config.alias} {installers[0]}{locked_flag}")
        return 0

    chosen = _pick_executable(detected, input_fn, is_tty)
    if chosen:
        record = registry.update_config(record.config.id, main_exe=chosen)

    print(f"Imported cage '{record.config.alias}' ({record.config.id})")
    print(f"  Path:    {record.root_dir}")
    print(f"  Network: {'on' if record.config.network else 'off'}")
    print(f"  MainEXE: {record.config.main_exe or '(not set yet)'}")
    if installers:
        print(
            "  Tip: Installer also found -> "
            f"proton-cage install {record.config.alias} {installers[0]}"
        )
    return 0


def _handle_install(
    args: argparse.Namespace,
    registry: CageRegistry,
    global_cfg: GlobalConfig,
    input_fn: Callable[[str], str],
    is_tty: bool,
    executor: CommandExecutor | None,
) -> int:
    cage = registry.get_cage(args.cage)
    before_exes = snapshot_prefix_exes(cage)
    extra_args = _strip_remainder_separator(args.exe_args)

    display_override = DisplayMode(args.display) if args.display else None
    if (
        display_override is None
        and is_tty
        and (shutil.which("Xwayland") or shutil.which("gamescope"))
    ):
        reply = input_fn(
            "Use isolated Xwayland window for this installer (better scaling & Alt+Tab)? [Y/n]: "
        ).strip()
        if reply.lower() not in ("n", "no"):
            display_override = DisplayMode.XWAYLAND_ISOLATED

    print(
        "Tip: Set the installer destination path to C:\\Games\\... "
        "(avoid Z:\\, which maps to bwrap's RAM-capped tmpfs)."
    )

    rc = exec_in_cage(
        cage,
        args.installer_exe,
        mount_ro_dir=args.mount_ro,
        global_config=global_cfg,
        network_override=args.network,
        proton_override=args.proton,
        display_override=display_override,
        debug_log=args.debug,
        extra_args=extra_args,
        executor=executor,
    )

    after_exes = snapshot_prefix_exes(cage)
    newly_installed = diff_new_exes(before_exes, after_exes)
    if newly_installed:
        print("")
        print(f"Detected {len(newly_installed)} newly installed executable(s) in prefix:")
        chosen = _pick_executable(newly_installed, input_fn, is_tty)
        if chosen:
            updated = registry.update_config(cage.config.id, main_exe=chosen)
            print(f"Set main_exe for '{updated.config.alias}' -> {updated.config.main_exe}")
            _maybe_cleanup_extracted_installer(cage, args.installer_exe, chosen, input_fn, is_tty)
        else:
            print(
                f"Skipped setting main_exe. You can run redistributables with "
                f"'proton-cage exec {cage.config.alias} <exe>' or set main_exe later."
            )
    else:
        print("No new .exe files detected in prefix/drive_c after installer exited.")
    return rc


def _maybe_cleanup_extracted_installer(
    cage: CageRecord,
    installer_exe: str,
    chosen_main_exe: str,
    input_fn: Callable[[str], str],
    is_tty: bool,
) -> None:
    """Offer to clear temporary installer files in `app/` once installed into `prefix/`."""
    norm_installer = installer_exe.strip().replace("\\", "/")
    if not (norm_installer.startswith("app/") and chosen_main_exe.startswith("prefix/")):
        return
    if not is_tty or not cage.app_dir.is_dir():
        return
    app_bytes = sum(
        p.stat().st_size for p in cage.app_dir.rglob("*") if p.is_file() and not p.is_symlink()
    )
    if app_bytes == 0:
        return
    reply = input_fn(
        f"Reclaim {format_bytes(app_bytes)} by deleting temporary installer files in app/? [y/N]: "
    ).strip()
    if reply.lower() in ("y", "yes"):
        for child in cage.app_dir.iterdir():
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child)
            else:
                child.unlink(missing_ok=True)
        print(f"Cleaned temporary installer files in {cage.app_dir}.")


if __name__ == "__main__":
    raise SystemExit(main())
