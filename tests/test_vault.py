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
        self.unmount_calls = 0

    def init_cipherdir(self, cipher_dir: Path, passphrase: str) -> None:
        self.passphrases_seen.append(passphrase)
        (cipher_dir / "gocryptfs.conf").write_text('{"Version": 2}\n', encoding="utf-8")

    def mount(
        self, cipher_dir: Path, mount_dir: Path, passphrase: str, *, idle_timeout: str
    ) -> None:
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
        if mount_dir.is_symlink():
            mount_dir.unlink()

    def is_mounted(self, mount_dir: Path) -> bool:
        return mount_dir in self.mounted_paths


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


if __name__ == "__main__":
    unittest.main()
