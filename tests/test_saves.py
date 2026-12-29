"""Unit tests for save-file discovery, checkpoints, and transparent self-uninstall."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from proton_cage import cli
from proton_cage.registry import CageRegistry
from proton_cage.saves import (
    create_checkpoint,
    format_save_report,
    inspect_saves,
    list_checkpoints,
    resolve_saves_shell_dir,
    restore_checkpoint,
)
from proton_cage.uninstall import (
    execute_self_uninstall,
    inspect_self_uninstall,
)
from proton_cage.vault import VaultManager


class _StubKeyring:
    def __init__(self, initial: str | None = None) -> None:
        self.secret = initial

    def store_secret(self, secret: str) -> None:
        self.secret = secret

    def lookup_secret(self) -> str | None:
        return self.secret

    def clear_secret(self) -> None:
        self.secret = None


class _StubAuthGate:
    def verify_password(self) -> None:
        return None


class _StubFuse:
    def init_cipherdir(self, cipher_dir: Path, passphrase: str) -> None:
        pass

    def mount(
        self, cipher_dir: Path, mount_dir: Path, passphrase: str, *, idle_timeout: str
    ) -> None:
        pass

    def unmount(self, mount_dir: Path) -> None:
        pass

    def is_mounted(self, mount_dir: Path) -> bool:
        return False


class SavesAndUninstallTests(unittest.TestCase):
    def test_inspect_saves_finds_prefix_and_app_save_dirs_and_checkpoints_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg = CageRegistry(root / "cages", root / "archived-saves")
            cage = reg.create_cage("RPG")

            # Seed both a Wine AppData save and an in-app Saves/ directory.
            prefix_save = (
                cage.prefix_dir
                / "pfx"
                / "drive_c"
                / "users"
                / "steamuser"
                / "AppData"
                / "Local"
                / "MyRPG"
                / "SaveGames"
                / "slot1.sav"
            )
            prefix_save.parent.mkdir(parents=True)
            prefix_save.write_text("hp=100", encoding="utf-8")

            app_save = cage.app_dir / "Saves" / "profile.json"
            app_save.parent.mkdir(parents=True)
            app_save.write_text('{"level": 5}', encoding="utf-8")

            report = inspect_saves(cage)
            self.assertEqual(len(report.prefix_candidates), 1)
            self.assertEqual(report.app_candidates, ("app/Saves",))
            self.assertGreaterEqual(len(report.recent_files), 2)
            rendered = format_save_report(report)
            self.assertIn("app/Saves", rendered)
            self.assertIn("MyRPG", rendered)

            # Save a checkpoint, corrupt the live saves, then restore cleanly.
            cp = create_checkpoint(cage, label="Before Boss")
            self.assertEqual(cp.file_count, 2)
            self.assertEqual(len(list_checkpoints(cage)), 1)

            prefix_save.write_text("hp=0", encoding="utf-8")
            app_save.write_text('{"level": 1}', encoding="utf-8")

            restored = restore_checkpoint(cage, "Before Boss")
            self.assertEqual(restored.name, cp.name)
            self.assertEqual(prefix_save.read_text(encoding="utf-8"), "hp=100")
            self.assertEqual(app_save.read_text(encoding="utf-8"), '{"level": 5}')

            # Shell directory resolves to the discovered save location.
            self.assertEqual(resolve_saves_shell_dir(cage).name, "MyRPG")

    def test_cli_saves_pin_and_checkpoint_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            reg = CageRegistry(data_dir / "cages", data_dir / "archived-saves")
            cage = reg.create_cage("PinnedDemo")
            save_file = cage.app_dir / "custom_saves" / "slot.sav"
            save_file.parent.mkdir(parents=True)
            save_file.write_text("v1", encoding="utf-8")

            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    cli.main(
                        ["saves", "PinnedDemo", "--pin", "app/custom_saves"],
                        data_root=data_dir,
                    ),
                    0,
                )
                self.assertEqual(
                    cli.main(
                        ["checkpoint", "save", "PinnedDemo", "act1"],
                        data_root=data_dir,
                    ),
                    0,
                )

            save_file.write_text("v2", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(
                    cli.main(["checkpoint", "list", "PinnedDemo"], data_root=data_dir), 0
                )
                self.assertEqual(
                    cli.main(["checkpoint", "restore", "PinnedDemo", "latest"], data_root=data_dir),
                    0,
                )
            self.assertIn("act1", buf.getvalue())
            self.assertEqual(save_file.read_text(encoding="utf-8"), "v1")

    def test_self_uninstall_export_and_wipe_clears_keyring_and_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            runtime_dir = root / "runtime"
            bin_path = root / "bin" / "proton-cage"
            export_dir = root / "exported"

            bin_path.parent.mkdir(parents=True)
            bin_path.write_text("#!/bin/sh\n", encoding="utf-8")
            (data_dir / "app").mkdir(parents=True)
            archived_save = data_dir / "archived-saves" / "c_1111" / "save.dat"
            archived_save.parent.mkdir(parents=True)
            archived_save.write_text("important-save", encoding="utf-8")

            keyring = _StubKeyring(initial="master-secret")
            vault = VaultManager(
                data_dir,
                runtime_dir=runtime_dir,
                keyring=keyring,
                auth_gate=_StubAuthGate(),
                fuse=_StubFuse(),
            )
            inv = inspect_self_uninstall(
                data_root=data_dir, runtime_dir=runtime_dir, bin_path=bin_path
            )
            execute_self_uninstall(
                inv, mode="export-and-wipe", export_dir=export_dir, vault_manager=vault
            )

            self.assertFalse(bin_path.exists())
            self.assertFalse(data_dir.exists())
            self.assertIsNone(keyring.secret)
            self.assertEqual(
                (export_dir / "archived-saves" / "c_1111" / "save.dat").read_text(encoding="utf-8"),
                "important-save",
            )


if __name__ == "__main__":
    unittest.main()
