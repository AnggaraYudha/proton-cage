"""Encrypted hidden vault (`gocryptfs`) with Ubuntu Login Keyring and auto-lock lifecycle.

Architecture (Ports & Adapters):
- `KeyringPort`: stores/retrieves the random 256-bit vault key in Ubuntu's GNOME `login`
  keyring (which PAM automatically re-encrypts whenever the user rotates their Ubuntu password).
- `AuthGatePort`: verifies the user's current Ubuntu/sudo password before unlocking.
- `FuseMountPort`: drives `gocryptfs` (passphrase piped via stdin, never CLI args) and
  `fusermount3` unmount with retry backoff.
"""

from __future__ import annotations

import os
import secrets
import shutil
import signal
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from types import FrameType
from typing import Protocol

from proton_cage.registry import CageRegistry

KEYRING_SERVICE = "proton-cage"
KEYRING_ACCOUNT = "vault-master-key"
KEYRING_LABEL = "proton-cage encrypted vault master key"
DEFAULT_IDLE_TIMEOUT = "30m"


class VaultError(RuntimeError):
    """Raised on vault initialization, mount, unmount, or keyring failures."""


class VaultAuthError(VaultError):
    """Raised when user password verification fails or is cancelled."""


@dataclass(frozen=True)
class VaultStatus:
    initialized: bool
    mounted: bool
    cipher_dir: Path
    mount_dir: Path


class KeyringPort(Protocol):
    def store_secret(self, secret: str) -> None: ...
    def lookup_secret(self) -> str | None: ...
    def clear_secret(self) -> None: ...


class AuthGatePort(Protocol):
    def verify_password(self) -> None: ...


class FuseMountPort(Protocol):
    def init_cipherdir(self, cipher_dir: Path, passphrase: str) -> None: ...
    def mount(
        self, cipher_dir: Path, mount_dir: Path, passphrase: str, *, idle_timeout: str
    ) -> None: ...
    def unmount(self, mount_dir: Path) -> None: ...
    def is_mounted(self, mount_dir: Path) -> bool: ...


class GnomeKeyringAdapter:
    """Stores the vault master key in Ubuntu's GNOME `login` keyring via `secret-tool`."""

    def store_secret(self, secret: str) -> None:
        tool = shutil.which("secret-tool")
        if not tool:
            raise VaultError(
                "secret-tool not found. Install with: sudo apt install libsecret-tools"
            )
        proc = subprocess.run(
            [
                tool,
                "store",
                f"--label={KEYRING_LABEL}",
                "service",
                KEYRING_SERVICE,
                "account",
                KEYRING_ACCOUNT,
            ],
            input=secret,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise VaultError(f"Failed to store vault key in GNOME Keyring: {detail}")

    def lookup_secret(self) -> str | None:
        tool = shutil.which("secret-tool")
        if not tool:
            raise VaultError(
                "secret-tool not found. Install with: sudo apt install libsecret-tools"
            )
        proc = subprocess.run(
            [tool, "lookup", "service", KEYRING_SERVICE, "account", KEYRING_ACCOUNT],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            return None
        value = proc.stdout.strip()
        return value or None

    def clear_secret(self) -> None:
        tool = shutil.which("secret-tool")
        if not tool:
            return
        subprocess.run(
            [tool, "clear", "service", KEYRING_SERVICE, "account", KEYRING_ACCOUNT],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )


class SudoAuthGate:
    """Verifies the user's current Ubuntu/sudo password without caching a sudo timestamp."""

    def verify_password(self) -> None:
        sudo_bin = shutil.which("sudo")
        if not sudo_bin:
            raise VaultAuthError("sudo binary not found for password verification.")
        # `-k` forces a fresh password prompt every time; `-v` validates without running a command.
        proc = subprocess.run(
            [sudo_bin, "-k", "-v", "-p", "[proton-cage vault] Ubuntu password for %u: "],
            check=False,
        )
        # Immediately invalidate the sudo timestamp so unlocking the vault never leaves
        # an active sudo session open in the caller's terminal.
        subprocess.run([sudo_bin, "-k"], capture_output=True, check=False)
        if proc.returncode != 0:
            raise VaultAuthError("Ubuntu password verification failed or was cancelled.")


class GoCryptFSAdapter:
    """Drives `gocryptfs` and `fusermount3`, piping passphrases strictly over stdin."""

    def init_cipherdir(self, cipher_dir: Path, passphrase: str) -> None:
        gocryptfs = shutil.which("gocryptfs")
        if not gocryptfs:
            raise VaultError("gocryptfs not found. Install with: sudo apt install gocryptfs")
        proc = subprocess.run(
            [gocryptfs, "-q", "-init", "-passfile", "/dev/stdin", str(cipher_dir)],
            input=f"{passphrase}\n",
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise VaultError(f"gocryptfs init failed: {detail}")

    def mount(
        self, cipher_dir: Path, mount_dir: Path, passphrase: str, *, idle_timeout: str
    ) -> None:
        gocryptfs = shutil.which("gocryptfs")
        if not gocryptfs:
            raise VaultError("gocryptfs not found. Install with: sudo apt install gocryptfs")
        # `-idle` acts as a crash failsafe if proton-cage itself is SIGKILLed while mounted.
        proc = subprocess.run(
            [
                gocryptfs,
                "-q",
                "-idle",
                idle_timeout,
                "-passfile",
                "/dev/stdin",
                str(cipher_dir),
                str(mount_dir),
            ],
            input=f"{passphrase}\n",
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise VaultError(f"gocryptfs mount failed: {detail}")

    def unmount(self, mount_dir: Path) -> None:
        fusermount = shutil.which("fusermount3") or shutil.which("fusermount")
        if not fusermount:
            raise VaultError("fusermount3 not found. Install with: sudo apt install fuse3")

        # Brief retry loop lets wineserver finish closing any trailing handles cleanly.
        last_error = ""
        for delay in (0.0, 0.25, 0.5, 1.0, 1.5):
            if delay > 0:
                time.sleep(delay)
            if not self.is_mounted(mount_dir):
                break
            proc = subprocess.run(
                [fusermount, "-u", str(mount_dir)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode == 0:
                break
            last_error = (proc.stderr or proc.stdout).strip()
        else:
            # Last-resort lazy unmount so the mountpoint disappears immediately even if busy.
            lazy = subprocess.run(
                [fusermount, "-uz", str(mount_dir)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if lazy.returncode != 0:
                raise VaultError(f"Failed to unmount vault at {mount_dir}: {last_error}")

        _cleanup_empty_mount_dir(mount_dir)

    def is_mounted(self, mount_dir: Path) -> bool:
        target = os.path.normpath(str(mount_dir))
        try:
            mounts_text = Path("/proc/mounts").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        for line in mounts_text.splitlines():
            parts = line.split(" ")
            if len(parts) >= 2 and os.path.normpath(parts[1]) == target:
                return True
        return False


def default_runtime_dir() -> Path:
    """Return `$XDG_RUNTIME_DIR/proton-cage` (in-RAM tmpfs, wiped on logout/reboot)."""
    override = os.environ.get("PROTON_CAGE_RUNTIME_DIR")
    if override:
        return Path(override).expanduser().resolve()
    xdg = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    return Path(xdg) / "proton-cage"


class VaultManager:
    """High-level coordinator for the hidden `gocryptfs` vault and auto-lock lifecycle."""

    def __init__(
        self,
        data_root: Path,
        *,
        runtime_dir: Path | None = None,
        keyring: KeyringPort | None = None,
        auth_gate: AuthGatePort | None = None,
        fuse: FuseMountPort | None = None,
        idle_timeout: str = DEFAULT_IDLE_TIMEOUT,
    ) -> None:
        self.cipher_dir = data_root / "vault.enc"
        self.runtime_dir = runtime_dir or default_runtime_dir()
        self.mount_dir = self.runtime_dir / "vault"
        self.keyring = keyring or GnomeKeyringAdapter()
        self.auth_gate = auth_gate or SudoAuthGate()
        self.fuse = fuse or GoCryptFSAdapter()
        self.idle_timeout = idle_timeout

    def status(self) -> VaultStatus:
        return VaultStatus(
            initialized=(self.cipher_dir / "gocryptfs.conf").is_file(),
            mounted=self.fuse.is_mounted(self.mount_dir),
            cipher_dir=self.cipher_dir,
            mount_dir=self.mount_dir,
        )

    def init_vault(self) -> VaultStatus:
        """Initialize `vault.enc/`, store a random 256-bit key in GNOME Keyring, and lock."""
        if self.status().initialized:
            raise VaultError(f"Encrypted vault already exists at {self.cipher_dir}.")

        self.auth_gate.verify_password()

        master_key = secrets.token_urlsafe(32)
        self.cipher_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.cipher_dir, 0o700)

        try:
            self.fuse.init_cipherdir(self.cipher_dir, master_key)
            self.keyring.store_secret(master_key)

            # Mount once to pre-create internal layout (`cages/` + `archived-saves/`), then lock.
            self._prepare_mount_dir()
            self.fuse.mount(
                self.cipher_dir, self.mount_dir, master_key, idle_timeout=self.idle_timeout
            )
            try:
                (self.mount_dir / "cages").mkdir(exist_ok=True)
                (self.mount_dir / "archived-saves").mkdir(exist_ok=True)
            finally:
                self.fuse.unmount(self.mount_dir)
        except BaseException:
            if self.fuse.is_mounted(self.mount_dir):
                try:
                    self.fuse.unmount(self.mount_dir)
                except VaultError:
                    pass
            shutil.rmtree(self.cipher_dir, ignore_errors=True)
            raise

        return self.status()

    def lock(self) -> bool:
        """Explicitly unmount the vault if currently mounted; returns True if it was mounted."""
        if not self.fuse.is_mounted(self.mount_dir):
            _cleanup_empty_mount_dir(self.mount_dir)
            return False
        self.fuse.unmount(self.mount_dir)
        return True

    @contextmanager
    def unlocked(self) -> Iterator[CageRegistry]:
        """RAII context manager: authenticates, mounts vault, yields registry, and auto-locks."""
        st = self.status()
        if not st.initialized:
            raise VaultError("Encrypted vault is not initialized yet. Run: proton-cage vault init")

        if st.mounted:
            yield CageRegistry(
                cages_dir=self.mount_dir / "cages",
                archived_saves_dir=self.mount_dir / "archived-saves",
            )
            return

        self.auth_gate.verify_password()
        master_key = self.keyring.lookup_secret()
        if not master_key:
            raise VaultError(
                "Vault key not found in Ubuntu Login Keyring. Ensure your desktop keyring is "
                "unlocked or re-store the key."
            )

        self._prepare_mount_dir()
        self.fuse.mount(self.cipher_dir, self.mount_dir, master_key, idle_timeout=self.idle_timeout)

        # Convert SIGTERM into SystemExit so Python's `finally:` block always runs auto-lock.
        prev_sigterm = signal.getsignal(signal.SIGTERM)
        prev_sigint = signal.getsignal(signal.SIGINT)

        def _handle_terminate(signum: int, _frame: FrameType | None) -> None:
            raise SystemExit(128 + signum)

        try:
            try:
                signal.signal(signal.SIGTERM, _handle_terminate)
                signal.signal(signal.SIGINT, _handle_terminate)
            except ValueError:
                # signal.signal only works on the main thread (e.g. unit test runner threads).
                pass

            (self.mount_dir / "cages").mkdir(exist_ok=True)
            (self.mount_dir / "archived-saves").mkdir(exist_ok=True)
            yield CageRegistry(
                cages_dir=self.mount_dir / "cages",
                archived_saves_dir=self.mount_dir / "archived-saves",
            )
        finally:
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
                signal.signal(signal.SIGINT, prev_sigint)
            except ValueError:
                pass
            self.fuse.unmount(self.mount_dir)

    def _prepare_mount_dir(self) -> None:
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.runtime_dir, 0o700)
        self.mount_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.mount_dir, 0o700)


def _cleanup_empty_mount_dir(mount_dir: Path) -> None:
    try:
        mount_dir.rmdir()
    except OSError:
        pass
    try:
        mount_dir.parent.rmdir()
    except OSError:
        pass
