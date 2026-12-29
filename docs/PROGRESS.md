# Development Progress

## CompletedSlices
- **Milestone 0:** Repo scaffolding (`pyproject.toml`, `AGENTS.md`, `docs/threat-model.md`, ADR 0001, `install.sh`/`uninstall.sh`, CI) + `proton-cage doctor` (8 unit tests).
- **Milestone 1 (Walking Skeleton):** `proton.py` (multi-library `libraryfolders.vdf` + Proton discovery), `sandbox.py` (pure fail-closed `bwrap` builder + tmpfs `/cage/proton` overlay), `runner.py` (`probe` + `test-run`), ADR 0002 Accepted.
- **Milestone 2 (Cage Lifecycle):** `config.py` (atomic TOML persistence), `registry.py` (opaque `c_<id>` cages, alias rename, save detection, transparent removal with save archival), `run_cage`, DXVK `init_session(True)` + auto display fallback, and CLI `create`/`list`/`rename`/`config`/`run`/`remove`.
- **Milestone 3 (Import & Installers):** `importer.py` (Zip-Slip/symlink inspection, `bwrap`-sandboxed extraction, prefix `.exe` diffing), `exec_in_cage` with read-only installer mounting (`/cage/installer`), and CLI `import`/`install`/`exec`.
- **Milestone 4 (Hidden Encrypted Vault):** `vault.py` (`gocryptfs` + Ubuntu GNOME Login Keyring + `sudo -k -v` auth gate + `$XDG_RUNTIME_DIR` ephemeral mount + signal-safe auto-lock), ADR 0003, stale-mount check in `doctor`, keyring wipe in `uninstall.sh`, and `vault` + `--locked` (`-L`) CLI integration.
- **Milestone 5 (Display Isolation, Save Toolkit & Self-Uninstall):** `DisplayMode.XWAYLAND_ISOLATED` (`gamescope` / private `Xwayland -displayfd`), `saves.py` (`saves`, `checkpoint save/list/restore/delete`, rolling `pre-restore` backup, bloat filtering, auto-locking `open-saves`), `run --detach` (`-d`), grouped CLI help, and transparent `self-uninstall`.
- **Milestone 6 (v1.1 Vault Auth & Migration):** `vault set-auth {custom|keyring}`, `vault passwd` (`gocryptfs -passwd` via pipe FD + stdin), `move --to-normal/--to-vault`, and `export` (dir or `.zip`).

## ActiveSlice
- Ready for Milestone 6 live verification + commit.

## NextSlice
- v2 backlog (optional): `--gamepad` (`/dev/input`) passthrough, optional TUI wrapper, reusable "vibecode + learning" skill.

## KnownIssues
- None yet.
