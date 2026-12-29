"""Transparent self-uninstaller (`proton-cage self-uninstall`)."""

from __future__ import annotations

import shutil
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from proton_cage.registry import format_bytes
from proton_cage.vault import VaultManager


@dataclass(frozen=True)
class UninstallInventory:
    bin_path: Path
    app_dir: Path
    data_root: Path
    runtime_dir: Path
    archived_saves_dir: Path
    data_bytes: int


def inspect_self_uninstall(
    *,
    data_root: Path,
    runtime_dir: Path,
    bin_path: Path | None = None,
) -> UninstallInventory:
    resolved_bin = bin_path or (Path.home() / ".local" / "bin" / "proton-cage")
    total_bytes = _dir_bytes(data_root) if data_root.exists() else 0
    return UninstallInventory(
        bin_path=resolved_bin,
        app_dir=data_root / "app",
        data_root=data_root,
        runtime_dir=runtime_dir,
        archived_saves_dir=data_root / "archived-saves",
        data_bytes=total_bytes,
    )


def format_uninstall_inventory(inv: UninstallInventory) -> str:
    lines = [
        "proton-cage managed paths:",
        f"  1. CLI wrapper:   {inv.bin_path} ({_exists_tag(inv.bin_path)})",
        f"  2. App code:      {inv.app_dir} ({_exists_tag(inv.app_dir)})",
        f"  3. User data:     {inv.data_root} ({format_bytes(inv.data_bytes)})",
        f"  4. Runtime dir:   {inv.runtime_dir} ({_exists_tag(inv.runtime_dir)})",
        "  5. Keyring entry: service=proton-cage, account=vault-master-key",
    ]
    return "\n".join(lines)


def execute_self_uninstall(
    inv: UninstallInventory,
    *,
    mode: str,
    export_dir: Path | None = None,
    vault_manager: VaultManager | None = None,
) -> None:
    """Execute one of: `'cli-only'`, `'export-and-wipe'`, or `'wipe'`."""
    if mode not in ("cli-only", "export-and-wipe", "wipe"):
        raise ValueError(f"Unknown self-uninstall mode: {mode!r}")

    if mode == "cli-only":
        _remove_path(inv.bin_path)
        _remove_path(inv.app_dir)
        return

    if mode == "export-and-wipe":
        if export_dir is None:
            raise ValueError("export-and-wipe mode requires an export destination directory.")
        dest = export_dir.expanduser().resolve()
        dest.mkdir(parents=True, exist_ok=True)
        if inv.archived_saves_dir.is_dir():
            shutil.copytree(inv.archived_saves_dir, dest / "archived-saves", dirs_exist_ok=True)

    vault = vault_manager or VaultManager(inv.data_root, runtime_dir=inv.runtime_dir)
    if vault.status().mounted:
        vault.lock()
    vault.keyring.clear_secret()

    _remove_path(inv.bin_path)
    _remove_path(inv.data_root)
    _remove_path(inv.runtime_dir)


def run_interactive_self_uninstall(
    *,
    data_root: Path,
    runtime_dir: Path,
    bin_path: Path | None = None,
    mode: str | None = None,
    export_dir: Path | None = None,
    yes: bool = False,
    input_fn: Callable[[str], str] = input,
    is_tty: bool = True,
    vault_manager: VaultManager | None = None,
) -> int:
    inv = inspect_self_uninstall(data_root=data_root, runtime_dir=runtime_dir, bin_path=bin_path)
    print(format_uninstall_inventory(inv))

    chosen_mode = mode
    chosen_export = export_dir
    if chosen_mode is None:
        if not is_tty:
            raise ValueError(
                "Non-interactive self-uninstall requires --mode (cli-only|export-and-wipe|wipe) "
                "with --yes."
            )
        print("")
        print("Choose uninstall mode:")
        print("  [1] Remove CLI only (preserve cages, config, saves, and vault)")
        print("  [2] Export archived saves to a folder, then wipe everything else")
        print("  [3] Complete wipe (remove CLI, all cages, vault, runtime dir, and keyring key)")
        print("  [q] Cancel")
        reply = input_fn("Selection [1/2/3/q]: ").strip().lower()
        if reply == "1":
            chosen_mode = "cli-only"
        elif reply == "2":
            chosen_mode = "export-and-wipe"
            if chosen_export is None:
                raw_path = input_fn("Export destination folder: ").strip()
                if not raw_path:
                    print("Cancelled.")
                    return 0
                chosen_export = Path(raw_path)
        elif reply == "3":
            chosen_mode = "wipe"
        else:
            print("Cancelled. Nothing was removed.")
            return 0

    if not yes and is_tty:
        confirm = input_fn(f"Confirm self-uninstall ({chosen_mode})? [y/N]: ").strip().lower()
        if confirm not in ("y", "yes"):
            print("Cancelled. Nothing was removed.")
            return 0

    execute_self_uninstall(
        inv,
        mode=chosen_mode,
        export_dir=chosen_export,
        vault_manager=vault_manager,
    )
    if chosen_mode == "cli-only":
        print(f"Removed proton-cage CLI. User data preserved at {inv.data_root}.")
    elif chosen_mode == "export-and-wipe":
        print(f"Exported archived saves to {chosen_export} and wiped proton-cage cleanly.")
    else:
        print("Completely removed proton-cage, all managed directories, and keyring secret.")
    return 0


def _exists_tag(path: Path) -> str:
    return "present" if path.exists() or path.is_symlink() else "absent"


def _remove_path(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
    elif path.is_dir():
        shutil.rmtree(path)


def _dir_bytes(path: Path) -> int:
    total = 0
    for item in path.rglob("*"):
        if item.is_file() and not item.is_symlink():
            try:
                total += item.stat().st_size
            except OSError:
                continue
    return total
