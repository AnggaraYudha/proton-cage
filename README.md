# proton-cage

A lightweight, auditable Linux CLI for running untrusted third-party Windows executables (portable builds and standard installers) via your existing native Steam Proton installation — strictly sandboxed from your personal Ubuntu files and completely invisible to the Steam client.

## Key Properties
- **Strict Host Isolation (`bwrap`):** Sandboxed processes never see your host `/home`, SSH keys, browser profiles, webcam, USB devices, or host D-Bus session.
- **Zero Steam Footprint:** Launches Steam's Proton binaries directly without creating non-Steam shortcuts or Steam activity.
- **Zero Runtime Dependencies:** Pure Python 3 standard library (`>= 3.12`) wrapping native Linux tools (`bwrap`, `gocryptfs`, `fusermount3`).
- **Optional Encrypted Vault & Clean Teardown:** Opaque on-disk cage IDs, optional `gocryptfs` hidden vault with auto-lock on exit, save-file checkpoints, and transparent uninstall.

## Requirements

### Required
- **OS:** Ubuntu Linux (Wayland recommended)
- **Python:** 3.12+ (`/usr/bin/python3` — no `pip` or virtualenv needed)
- **Sandbox:** `bubblewrap` (`sudo apt install bubblewrap`)
- **Steam + Proton:** Existing native Steam installation with at least one Steam Proton build (e.g., `Proton - Experimental` or `Proton 9/10`) and `Steam Linux Runtime 3.0 (sniper)`

### Optional (auto-detected when present)
- **Encrypted Vault:** `gocryptfs` and `libsecret-tools` (`sudo apt install gocryptfs libsecret-tools`)
- **`.7z` / `.rar` / `.iso` & Multi-Part Archives:** `7zip` (`sudo apt install 7zip`; single `.zip` works out of the box)
- **Isolated X11 Fallback:** `Xwayland` (ships with Ubuntu Wayland) or `gamescope` (`sudo apt install gamescope`)

## Installation

Clone the repository and run `./install.sh`:

```bash
git clone https://github.com/AnggaraYudha/proton-cage.git
cd proton-cage
./install.sh
```

- **Standard install (`./install.sh`):** Copies `src/proton_cage` into `~/.local/share/proton-cage/app/` and installs the `~/.local/bin/proton-cage` command. Once installed, you can safely delete the cloned repository folder (keep `./uninstall.sh` if you want to uninstall before `self-uninstall` is added).
- **Developer / editable install (`./install.sh --editable`):** Creates a symlink to this repo's `src/` instead of copying, so code edits take effect immediately without re-installing. Do not delete the repo while using `--editable`.

## Commands

Run `proton-cage --help` or `proton-cage <command> --help` for full option details. Pass `--locked` (`-L`) on any cage, installer, or save command to operate inside the encrypted vault with auto-lock on exit.

### Diagnostics & Quick Testing
| Command | Description |
| --- | --- |
| `proton-cage doctor` | Verify `bwrap`, display session, Steam Proton, and optional dependencies |
| `proton-cage probe [--net]` | Run live in-sandbox isolation checks (`/home`, `.ssh`, env, webcam, `/usr` RO, network) |
| `proton-cage test-run [exe \| --cmd-smoke]` | Run a Windows `.exe` (or built-in `cmd.exe` smoke test) in a temporary Proton prefix |

### Cage Management
| Command | Description |
| --- | --- |
| `proton-cage create <alias> [--from-dir DIR]` | Create a persistent isolated cage with an opaque on-disk ID |
| `proton-cage list [--locked]` | List configured cages (`-L` authenticates, lists hidden vault cages, and auto-locks) |
| `proton-cage rename <cage> <new-alias>` | Rename a cage's display alias without moving its opaque directory |
| `proton-cage config <cage> [--net on\|off]` | View or update saved per-cage defaults (`--net`, `--proton`, `--display`, `--main-exe`) |
| `proton-cage move <cage> {--to-normal \| --to-vault}` | Move an entire cage (app, prefix, saves, checkpoints) into or out of the vault |
| `proton-cage export <cage> <dir_or_zip> [-L]` | Export `<cage>/app/` with normal filenames to a directory or `.zip` archive |
| `proton-cage remove <cage> [--keep-saves \| --wipe]` | Preview disk usage & detected saves, then archive saves or wipe the cage |

### Importing, Installing & Running
| Command | Description |
| --- | --- |
| `proton-cage import <archive_or_dir> [--name ALIAS]` | Preview single or multi-part archives (`.zip`, `.7z`, `.rar`, `.iso`, `.001`, `.z01`+`.zip`, `.part1.rar`, `.rar`+`.r00`) or directories and extract inside `bwrap` |
| `proton-cage install <cage> <setup.exe> [--mount-ro DIR]` | Run an installer inside a cage (optional RO mount) and auto-detect newly installed `.exe`s |
| `proton-cage exec <cage> <any.exe> [--mount-ro DIR]` | Run arbitrary `.exe`s (redistributables, patchers, tools) inside an existing cage |
| `proton-cage run <cage> [--net \| --offline] [--detach]` | Launch a cage's main `.exe` (`-d` detaches so you can close the terminal) |

### Saves & Checkpoints
| Command | Description |
| --- | --- |
| `proton-cage saves <cage> [--pin REL_PATH]` | Auto-discover save folders (Wine prefix + `app/`) & recent files, or pin `saves_path` |
| `proton-cage checkpoint {save \| list \| restore \| delete} <cage>` | Create, list, restore (with rolling `pre-restore` backup), or delete in-cage snapshots |
| `proton-cage open-saves <cage>` | Open an interactive shell inside the cage's save folder (auto-locks vault on `exit`) |

### Encrypted Vault & Uninstall
| Command | Description |
| --- | --- |
| `proton-cage vault {init \| status \| list \| lock}` | Initialize, inspect, list, or lock the optional `gocryptfs` encrypted vault |
| `proton-cage vault set-auth {custom \| keyring}` | Switch vault authentication between a custom password and Ubuntu Login Keyring |
| `proton-cage vault passwd` | Change the custom vault passphrase (when using `custom` auth mode) |
| `proton-cage self-uninstall` | Transparently uninstall `proton-cage` (CLI only, export saves + wipe, or full wipe) |

## Uninstallation

```bash
./uninstall.sh
```

## Documentation
- [Threat Model](docs/threat-model.md)
- [Security Roadmap & Landscape Notes](docs/security-roadmap.md)
- [Architecture Decision Records](docs/adr/)
- [Development Progress](docs/PROGRESS.md)
