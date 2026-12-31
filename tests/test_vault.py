"""Unit tests for the encrypted gocryptfs vault, keyring/auth gates, and auto-lock lifecycle."""

from __future__ import annotations

import io
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from proton_cage import cli
from proton_cage.config import VaultAuthMode
from proton_cage.vault import (
    GoCryptFSAdapter,
    VaultAuthError,
    VaultError,
    VaultManager,
)


class FakeKeyring:
    def __init__(self, initial: str | None = None, *, fail_store: bool = False) -> None:
        self.secret = initial
        self.fail_store = fail_store

    def store_secret(self, secret: str) -> None:
        if self.fail_store:
            raise VaultError("keyring locked")
        self.secret = secret

    def lookup_secret(self) -> str | None:
        return self.secret

    def clear_secret(self) -> None:
        self.secret = None


class FakeAuthGate:
    def __init__(self, *, allow: bool = True) -> None:
        self.allow = allow
        self.verify_calls = 0

    def verify_password(self) -> None:
        self.verify_calls += 1
        if not self.allow:
            raise VaultAuthError("bad password")


class FakeFuse:
    """In-memory FUSE mount double backed by a sibling plaintext store directory."""

    def __init__(self, backing_dir: Path) -> None:
        self.backing_dir = backing_dir
        self.mounted_paths: set[Path] = set()
        self.passphrases_seen: list[str] = []
        self.active_passphrase: str | None = None
        self.unmount_calls = 0
        self.broken_mount = False

    def init_cipherdir(self, cipher_dir: Path, passphrase: str) -> None:
        self.passphrases_seen.append(passphrase)
        self.active_passphrase = passphrase
        (cipher_dir / "gocryptfs.conf").write_text('{"Version": 2}\n', encoding="utf-8")

    def change_passphrase(self, cipher_dir: Path, old_passphrase: str, new_passphrase: str) -> None:
        if old_passphrase != self.active_passphrase:
            raise VaultAuthError("Current vault passphrase is incorrect.")
        self.active_passphrase = new_passphrase
        self.passphrases_seen.append(new_passphrase)

    def mount(
        self, cipher_dir: Path, mount_dir: Path, passphrase: str, *, idle_timeout: str
    ) -> None:
        if self.active_passphrase is not None and passphrase != self.active_passphrase:
            raise VaultAuthError("Wrong passphrase")
        self.passphrases_seen.append(passphrase)
        self.backing_dir.mkdir(parents=True, exist_ok=True)
        # Replace empty mount_dir with a symlink to backing_dir to simulate live mount contents.
        if mount_dir.is_dir() and not mount_dir.is_symlink():
            mount_dir.rmdir()
        if not mount_dir.exists():
            mount_dir.symlink_to(self.backing_dir)
        self.mounted_paths.add(mount_dir)

    def unmount(self, mount_dir: Path) -> None:
        self.unmount_calls += 1
        self.mounted_paths.discard(mount_dir)
        self.broken_mount = False
        if mount_dir.is_symlink():
            mount_dir.unlink()

    def is_mounted(self, mount_dir: Path) -> bool:
        return mount_dir in self.mounted_paths

    def is_mount_broken(self, mount_dir: Path) -> bool:
        return self.broken_mount and mount_dir in self.mounted_paths


class VaultTests(unittest.TestCase):
    def test_init_vault_stores_random_key_creates_layout_and_leaves_locked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            keyring = FakeKeyring()
            auth = FakeAuthGate(allow=True)
            fuse = FakeFuse(root / "fake_backing")

            mgr = VaultManager(
                root / "data",
                runtime_dir=root / "runtime",
                keyring=keyring,
                auth_gate=auth,
                fuse=fuse,
            )
            st = mgr.init_vault()

            self.assertTrue(st.initialized)
            self.assertFalse(st.mounted)
            self.assertEqual(auth.verify_calls, 1)
            self.assertIsNotNone(keyring.secret)
            self.assertGreaterEqual(len(keyring.secret or ""), 32)
            self.assertTrue((root / "fake_backing" / "cages").is_dir())
            self.assertTrue((root / "fake_backing" / "archived-saves").is_dir())

    def test_init_vault_rolls_back_cipherdir_if_keyring_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mgr = VaultManager(
                root / "data",
                runtime_dir=root / "runtime",
                keyring=FakeKeyring(fail_store=True),
                auth_gate=FakeAuthGate(),
                fuse=FakeFuse(root / "fake_backing"),
            )
            with self.assertRaises(VaultError):
                mgr.init_vault()
            self.assertFalse((root / "data" / "vault.enc").exists())

    def test_unlocked_auto_locks_on_normal_exit_and_on_exception(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            keyring = FakeKeyring()
            auth = FakeAuthGate()
            fuse = FakeFuse(root / "fake_backing")
            mgr = VaultManager(
                root / "data",
                runtime_dir=root / "runtime",
                keyring=keyring,
                auth_gate=auth,
                fuse=fuse,
            )
            mgr.init_vault()

            with mgr.unlocked() as reg:
                self.assertTrue(mgr.status().mounted)
                reg.create_cage("PrivateTitle")
            self.assertFalse(mgr.status().mounted)

            with self.assertRaises(RuntimeError):
                with mgr.unlocked():
                    self.assertTrue(mgr.status().mounted)
                    raise RuntimeError("simulated crash")
            # Auto-lock MUST run even after an uncaught exception.
            self.assertFalse(mgr.status().mounted)

    def test_failed_auth_blocks_mount_before_touching_keyring(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            keyring = FakeKeyring()
            auth = FakeAuthGate(allow=True)
            fuse = FakeFuse(root / "fake_backing")
            mgr = VaultManager(
                root / "data",
                runtime_dir=root / "runtime",
                keyring=keyring,
                auth_gate=auth,
                fuse=fuse,
            )
            mgr.init_vault()

            auth.allow = False
            with self.assertRaises(VaultAuthError):
                with mgr.unlocked():
                    pass
            self.assertFalse(mgr.status().mounted)

    def test_cli_hidden_cages_never_appear_in_normal_list_and_keep_saves_encrypted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            keyring = FakeKeyring()
            auth = FakeAuthGate()
            fuse = FakeFuse(root / "vault_backing")
            mgr = VaultManager(
                data_dir,
                runtime_dir=root / "runtime",
                keyring=keyring,
                auth_gate=auth,
                fuse=fuse,
            )

            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    cli.main(["vault", "init"], data_root=data_dir, vault_manager=mgr), 0
                )
                self.assertEqual(
                    cli.main(
                        ["create", "SecretApp", "--offline", "--locked"],
                        data_root=data_dir,
                        vault_manager=mgr,
                        interactive=False,
                    ),
                    0,
                )
            self.assertFalse(mgr.status().mounted)

            # Standard `list` MUST show zero trace of hidden vault cages.
            normal_buf = io.StringIO()
            with redirect_stdout(normal_buf):
                self.assertEqual(cli.main(["list"], data_root=data_dir, vault_manager=mgr), 0)
            self.assertNotIn("SecretApp", normal_buf.getvalue())
            self.assertIn("No cages configured yet.", normal_buf.getvalue())

            # `list --locked` authenticates, displays the hidden cage, and immediately auto-locks.
            locked_buf = io.StringIO()
            with redirect_stdout(locked_buf):
                self.assertEqual(
                    cli.main(["list", "--locked"], data_root=data_dir, vault_manager=mgr), 0
                )
            self.assertIn("SecretApp", locked_buf.getvalue())
            self.assertFalse(mgr.status().mounted)

            # Seed a save file inside the hidden cage and remove with --keep-saves:
            # saves MUST archive inside the encrypted vault, never into plaintext archived-saves/.
            cages_backing = root / "vault_backing" / "cages"
            cage_dir = next(cages_backing.iterdir())
            save_file = (
                cage_dir
                / "prefix"
                / "pfx"
                / "drive_c"
                / "users"
                / "steamuser"
                / "AppData"
                / "LocalLow"
                / "HiddenStudio"
                / "save.dat"
            )
            save_file.parent.mkdir(parents=True)
            save_file.write_text("secret-save", encoding="utf-8")

            with redirect_stdout(io.StringIO()):
                rc = cli.main(
                    ["remove", "SecretApp", "--locked", "--keep-saves", "--yes"],
                    data_root=data_dir,
                    vault_manager=mgr,
                    interactive=False,
                )
            self.assertEqual(rc, 0)
            self.assertFalse(mgr.status().mounted)
            self.assertFalse((data_dir / "archived-saves").exists())
            archived = list((root / "vault_backing" / "archived-saves").iterdir())
            self.assertEqual(len(archived), 1)

    def test_gocryptfs_adapter_never_passes_passphrase_on_cli_argv(self) -> None:
        secret = "SuperSecretPassphrase999"
        captured: dict[str, object] = {}

        def fake_run(argv, **kwargs):
            captured["argv"] = argv
            captured["input"] = kwargs.get("input")
            return subprocess.CompletedProcess(args=argv, returncode=0, stdout="", stderr="")

        adapter = GoCryptFSAdapter()
        with (
            patch("shutil.which", return_value="/usr/bin/gocryptfs"),
            patch("subprocess.run", side_effect=fake_run),
        ):
            adapter.mount(Path("/tmp/c"), Path("/tmp/m"), secret, idle_timeout="30m")

        argv = captured["argv"]
        assert isinstance(argv, list)
        self.assertNotIn(secret, " ".join(argv))
        self.assertIn("-passfile", argv)
        self.assertIn("/dev/stdin", argv)
        self.assertIn("-idle", argv)
        self.assertEqual(captured["input"], f"{secret}\n")

    def test_switch_keyring_to_custom_passwd_and_back_to_keyring(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            keyring = FakeKeyring()
            auth = FakeAuthGate()
            fuse = FakeFuse(root / "backing")
            prompts = iter(
                [
                    "my-custom-pass",
                    "my-custom-pass",
                    "my-custom-pass",
                    "my-custom-pass",
                    "rotated-pass",
                    "rotated-pass",
                    "rotated-pass",
                ]
            )
            mgr = VaultManager(
                data_dir,
                runtime_dir=root / "runtime",
                keyring=keyring,
                auth_gate=auth,
                fuse=fuse,
                prompt_fn=lambda _: next(prompts),
            )
            mgr.init_vault()
            self.assertEqual(mgr.status().auth_mode, VaultAuthMode.KEYRING)
            self.assertIsNotNone(keyring.secret)

            # Switch keyring -> custom: clears keyring and switches config.
            st_custom = mgr.set_auth_mode(VaultAuthMode.CUSTOM)
            self.assertEqual(st_custom.auth_mode, VaultAuthMode.CUSTOM)
            self.assertIsNone(keyring.secret)
            self.assertEqual(fuse.active_passphrase, "my-custom-pass")

            # Unlocking in custom mode uses custom prompt without sudo auth gate.
            sudo_before = auth.verify_calls
            with mgr.unlocked():
                self.assertTrue(mgr.status().mounted)
            self.assertEqual(auth.verify_calls, sudo_before)

            # Rotate custom password via change_custom_password().
            mgr.change_custom_password()
            self.assertEqual(fuse.active_passphrase, "rotated-pass")

            # Switch back custom -> keyring stores a fresh random key.
            st_keyring = mgr.set_auth_mode(VaultAuthMode.KEYRING)
            self.assertEqual(st_keyring.auth_mode, VaultAuthMode.KEYRING)
            self.assertIsNotNone(keyring.secret)
            self.assertEqual(fuse.active_passphrase, keyring.secret)

    def test_cli_move_between_vault_and_normal_and_export_zip_and_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            keyring = FakeKeyring()
            auth = FakeAuthGate()
            fuse = FakeFuse(root / "vault_backing")
            mgr = VaultManager(
                data_dir,
                runtime_dir=root / "runtime",
                keyring=keyring,
                auth_gate=auth,
                fuse=fuse,
            )

            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    cli.main(["vault", "init"], data_root=data_dir, vault_manager=mgr), 0
                )
                self.assertEqual(
                    cli.main(
                        ["create", "MoveMe", "--offline", "--locked"],
                        data_root=data_dir,
                        vault_manager=mgr,
                        interactive=False,
                    ),
                    0,
                )

            # Populate files in the hidden cage's app/ folder.
            cage_dir = next((root / "vault_backing" / "cages").iterdir())
            (cage_dir / "app" / "Game.exe").write_bytes(b"MZ")
            (cage_dir / "app" / "Data").mkdir()
            (cage_dir / "app" / "Data" / "level.dat").write_text("ok", encoding="utf-8")

            # Export directly from the locked vault to a .zip archive.
            zip_out = root / "exported.zip"
            with redirect_stdout(io.StringIO()):
                rc_exp = cli.main(
                    ["export", "MoveMe", str(zip_out), "--locked"],
                    data_root=data_dir,
                    vault_manager=mgr,
                )
            self.assertEqual(rc_exp, 0)
            self.assertTrue(zip_out.is_file())
            self.assertFalse(mgr.status().mounted)

            # Move the entire cage out of the vault into normal storage.
            with redirect_stdout(io.StringIO()):
                rc_mv = cli.main(
                    ["move", "MoveMe", "--to-normal"],
                    data_root=data_dir,
                    vault_manager=mgr,
                )
            self.assertEqual(rc_mv, 0)
            self.assertFalse(mgr.status().mounted)
            self.assertEqual(list((root / "vault_backing" / "cages").iterdir()), [])
            normal_cages = list((data_dir / "cages").iterdir())
            self.assertEqual(len(normal_cages), 1)
            self.assertTrue((normal_cages[0] / "app" / "Data" / "level.dat").is_file())

            # Export from normal storage to a regular directory.
            dir_out = root / "exported_dir"
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    cli.main(["export", "MoveMe", str(dir_out)], data_root=data_dir), 0
                )
            self.assertEqual((dir_out / "Data" / "level.dat").read_text(encoding="utf-8"), "ok")

            # Move back into the vault.
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    cli.main(
                        ["move", "MoveMe", "--to-vault"],
                        data_root=data_dir,
                        vault_manager=mgr,
                    ),
                    0,
                )
            self.assertEqual(list((data_dir / "cages").iterdir()), [])
            self.assertEqual(len(list((root / "vault_backing" / "cages").iterdir())), 1)

    def test_unlocked_auto_heals_broken_enotconn_fuse_mount(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            keyring = FakeKeyring()
            auth = FakeAuthGate()
            fuse = FakeFuse(root / "backing")
            mgr = VaultManager(
                data_dir,
                runtime_dir=root / "runtime",
                keyring=keyring,
                auth_gate=auth,
                fuse=fuse,
            )
            mgr.init_vault()

            with mgr.unlocked() as reg:
                reg.create_cage("RecoveredApp")

            # Simulate a crashed gocryptfs daemon leaving a dead ENOTCONN entry in /proc/mounts.
            fuse.mounted_paths.add(mgr.mount_dir)
            fuse.broken_mount = True
            self.assertTrue(mgr.status().mount_broken)

            auth_before = auth.verify_calls
            with mgr.unlocked() as reg:
                cages = reg.list_cages()
                self.assertEqual([c.config.alias for c in cages], ["RecoveredApp"])
            # Must have re-authenticated, remounted fresh, and auto-locked cleanly on exit.
            self.assertEqual(auth.verify_calls, auth_before + 1)
            self.assertFalse(mgr.status().mounted)
            self.assertFalse(mgr.status().mount_broken)


if __name__ == "__main__":
    unittest.main()
