# Security Roadmap & Landscape Notes

Reference notes comparing `proton-cage` against other isolation layers, explicitly separated by **runtime footprint and gaming impact** so future decisions never accidentally compromise the lightweight CLI goal.

## Where `proton-cage` Already Stands Out
- **Sandboxed Archive Extraction:** Pre-scans `.zip`/`.7z`/`.rar` for Zip-Slip path traversal and symlinks and unpacks inside an offline `bwrap` sandbox before any executable runs.
- **Zero Steam Duplication & Zero Steam Footprint:** Reuses native Steam's existing Proton binaries directly without registering non-Steam shortcuts or exposing host `/home`.
- **In-RAM Encrypted Vault (`gocryptfs` on `$XDG_RUNTIME_DIR`):** Encrypts contents *and* filenames/directory structure at rest with dual auth modes (`keyring` / `custom`) and automatic re-locking on exit, signal, idle timeout, or hard crash.

---

## Tier 1 — Lightweight / Zero-to-Negligible Gaming Overhead
*Compatible with `proton-cage`'s lightweight philosophy; safe candidates if hardened further in v2.*

| Enhancement | Security Gain | Runtime / Gaming Impact | Engineering Complexity |
| --- | --- | --- | --- |
| **`bwrap --cap-drop ALL`** | Explicitly drops all Linux capabilities inside the sandboxed user namespace (redundant with unprivileged userns in many cases, good defense-in-depth). | **0% overhead** (single CLI flag). | Trivial (1 line in `sandbox.py`). |
| **`bwrap --seccomp <fd>` (cBPF syscall filter)** | Blocks high-risk Linux kernel-exploit syscalls (`io_uring`, `bpf`, `ptrace`, `userfaultfd`, `keyctl`, `kexec_load`) that Windows games never need. *(Note: `bwrap` supports seccomp natively — no need to switch to Firejail.)* | **< 0.1% overhead** (kernel BPF check). Zero FPS loss if Wine/fsync syscalls (`futex`, `futex_waitv`) remain allowed. | Medium — must ship/test a clean x86_64 cBPF denylist so Proton updates never break. |
| **Post-Run Forensic Diffing (`--audit`, inspired by `wine-quarantine`)** | Snapshots `prefix/` file tree and Wine `.reg` hives *before* launch and prints a post-exit diff of newly created/modified files and registry keys. | **0% in-game FPS overhead** (runs only before launch and after exit; never hooks live syscalls). | Low–Medium (pure Python file/reg diffing). |

> [!WARNING]
> **Avoid live syscall tracing (`strace` / `ptrace` tripwires) during gameplay:** Unlike post-run diffing, intercepting syscalls live tanks FPS, adds micro-stutter, and can trigger timing bugs inside Wine/Proton.

---

## Tier 2 — Ecosystem Alternatives (Incompatible With Lightweight CLI Goal)
*Useful reference points, but adopting them would bloat `proton-cage` or increase attack surface.*

- **Bottles / Heroic Games Launcher (Flatpak + Flatseal):** Uses `bubblewrap` via Flatpak under the hood, but requires multi-GB Flatpak/GUI runtimes and often duplicates Wine/Proton runners — the exact overhead `proton-cage` avoids.
- **Firejail:** Adds seccomp/capabilities out of the box, but relies on a **setuid-root** binary (larger local privilege-escalation attack surface than unprivileged `bwrap`). Adding `--cap-drop ALL` + `--seccomp` directly to `bwrap` achieves the same hardening without setuid.
- **Sandboxie-Plus (Hardened Mode):** Windows-only kernel driver (`SbieDrv`); not applicable on Linux.

---

## Tier 3 — Heavy / Architectural Shift (Solves Kernel-Exploit Non-Goal, Hurts Simplicity/Gaming)
*Only worth pursuing if your threat model escalates to actively running suspected kernel-exploit malware rather than isolating untrusted third-party binaries.*

| Technology | Security Gain | Why It Breaks Lightweight / Gaming Goals |
| --- | --- | --- |
| **MicroVMs (`muvm` / KVM + Mesa Venus / VirGL)** | Hardware-virtualized separate guest Linux kernel — traps Linux kernel zero-days inside the microVM. | Turns `proton-cage` into a VM orchestrator requiring KVM, a guest rootfs, and a virtualized Vulkan stack (`Venus`). Expect **5–25% GPU/VRAM overhead** plus Vulkan extension gaps that can break DXVK/VKD3D shaders on Intel iGPUs. |
| **Qubes OS + Dedicated PCI GPU Passthrough** | Gold-standard Xen HVM hardware isolation (even GPU driver exploits stay trapped). | Requires replacing Ubuntu with Qubes OS **and** a second dedicated physical GPU (impossible on single-iGPU laptops). |
