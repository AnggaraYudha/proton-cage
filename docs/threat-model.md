# Threat Model

## Assets Protected
1. **Host Personal Data:** User home directory (`/home/<user>`), SSH/GPG keys, browser profiles/cookies, documents, and work files.
2. **Host System Integrity:** Avoiding scattered configuration files, unintended persistent background services, or leftover system modifications after uninstall.
3. **Steam Client Isolation:** Preventing third-party executions from mutating Steam library metadata or broadcasting client activity.
4. **At-Rest Privacy (Optional Hidden Vault):** Protecting stored application titles, publisher directories, and save files from casual browsing or offline disk inspection when locked.

## Threat Actors & Attack Vectors (In Scope)
1. **Malicious or Telemetry-Heavy Windows Binaries (`.exe`):**
   - Attempting to read `/home/<user>` via Wine's `Z:\` drive or host symlinks.
   - Attempting to exfiltrate data or phone home over the network when offline.
   - Attempting to access webcams (`/dev/video*`), USB devices, host D-Bus, or inject terminal keystrokes (`TIOCSTI`).
   - Leaving orphan `wineserver` processes after exit.
2. **Crafted Archives (`.zip`, `.7z`, `.rar`):**
   - Path traversal ("Zip Slip", e.g., `../../../.ssh/authorized_keys`) or malicious symlinks pointing outside the extraction directory.
3. **At-Rest Disk Inspection (When Vault Is Locked):**
   - Listing plaintext directory names, publisher folders, or save files on disk while the hidden vault is locked or after a hard power-off/reboot.

## Mitigations
- **Linux Namespaces (`bwrap --unshare-all --die-with-parent --new-session`):** Isolates mount, PID, IPC, UTS, cgroup, and (by default) network namespaces. Host `/home` is never mounted inside the sandbox.
- **Sandboxed Archive Extraction:** Archives are pre-inspected for suspicious paths and extracted inside a network-less `bwrap` sandbox with only the target cage directory writable.
- **Display & Device Minimization:** Only `/dev/dri` (GPU), PipeWire/PulseAudio, and the selected display socket are exposed. Prefer native Wayland (`PROTON_ENABLE_WAYLAND=1`) to prevent X11 cross-window snooping; fallback to isolated nested XWayland/gamescope where available.
- **In-RAM FUSE Decryption (`gocryptfs` on `$XDG_RUNTIME_DIR`):** Plaintext views exist only in RAM while unlocked; `try/finally`, signal handlers, and idle timeout re-lock automatically.

## Explicit Non-Goals (Out of Scope)
- **Linux Kernel Exploits / Container Escapes:** `bwrap` shares the host Linux kernel; defending against zero-day kernel privilege escalation requires a VM (e.g., KVM/QEMU).
- **Active Root Adversary During Unlocked Playback:** A privileged host root user inspecting the system *while* a vault is actively mounted can read mounted files or process memory.
- **Hardware / Firmware Attacks:** Physical tampering or GPU firmware exploits.
