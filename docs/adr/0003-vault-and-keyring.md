# ADR 0003: Hidden Encrypted Vault (`gocryptfs`) & Ubuntu Login Keyring

- **Status:** Accepted
- **Date:** 2026-12-29

## Context
Users need optional at-rest encryption for private cages so neither file contents nor directory/publisher/executable names exist in plaintext on disk when locked, without maintaining a separate static passphrase that breaks whenever they rotate their Ubuntu login/sudo password, and without leaving decrypted files behind after a game exits or crashes.

## Decision
1. **Storage Backend (`gocryptfs` FUSE AES-256-GCM):**
   - Stores ciphertext (contents + encrypted filenames) in `~/.local/share/proton-cage/vault.enc/` (`0700`).
   - Projects the decrypted virtual view only in RAM via FUSE at `$XDG_RUNTIME_DIR/proton-cage/vault/` (`tmpfs`, `0700`), which the OS automatically wipes on logout, reboot, or hard crash.
   - Uses hardware AES-NI (~500 MB/s – 1.5+ GB/s), grows dynamically with zero fixed disk-image sizing, and requires no root privileges to mount/unmount.
2. **Key Management (Dual Auth Modes: GNOME Login Keyring or Custom Passphrase):**
   - **`keyring` mode (default):** `proton-cage vault init` generates a random 256-bit master key (`secrets.token_urlsafe(32)`) and stores it in Ubuntu's `login` keyring via `secret-tool`. `pam_gnome_keyring` automatically re-encrypts the `login` keyring whenever the user rotates their Ubuntu password. Every unlock verifies the current Ubuntu password via `sudo -k -v` (and clears the timestamp with `sudo -k`).
   - **`custom` mode:** Stores no secret in GNOME Keyring and requires no `sudo`; unlocks prompt via `getpass.getpass()` and pipe the custom passphrase directly into `gocryptfs -passfile /dev/stdin`.
   - **Instant Switching (`vault set-auth {custom|keyring}` & `vault passwd`):** Uses `gocryptfs -passwd` with an anonymous pipe FD (`-passfile /proc/self/fd/<fd>`) for the old password and `stdin` for the new password, re-wrapping the 32-byte master key in `gocryptfs.conf` in ~0.1s without re-encrypting vault files.
   - Passphrases are never passed via CLI arguments or written to temporary files.
3. **Crash-Resilient Auto-Lock (RAII + Signals + Idle Timeout):**
   - `VaultManager.unlocked()` wraps every locked operation in `try/finally` + `SIGINT`/`SIGTERM` handlers that retry `fusermount3 -u` (with `-uz` last-resort fallback) and `rmdir` the mountpoint.
   - `gocryptfs -idle 30m` serves as an independent failsafe if `proton-cage` is terminated with `SIGKILL`.
4. **Zero-Trace Hidden Listing:**
   - `proton-cage list` queries only normal cages; hidden cages live exclusively inside `vault.enc` and are accessed via explicit `--locked` (`-L`) or `proton-cage vault list`.

## Consequences
- **Positive:** Zero plaintext titles/publishers on disk when locked, zero password-rotation lockout, automatic lock on exit/crash, and hidden cage save archives stay encrypted inside `vault/archived-saves/`.
- **Negative:** Requires `gocryptfs` and `libsecret-tools` (`apt`), and assumes an active desktop session with GNOME Keyring unlocked on login.

## Revisit Triggers
- If headless/SSH-only usage without GNOME Keyring is needed later, a fallback passphrase-prompt `KeyringPort` adapter can be added without modifying `VaultManager`.
