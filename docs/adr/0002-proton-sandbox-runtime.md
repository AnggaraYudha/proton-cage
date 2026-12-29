# ADR 0002: Direct Steam Proton Execution Inside `bwrap`

- **Status:** Accepted (verified live on Ubuntu 26.04 with `Proton - Experimental` 11.0-100 + `fsync`)
- **Date:** 2026-12-29

## Context
Steam normally launches modern Proton builds through **Steam Linux Runtime 3.0 (Sniper)** (`pressure-vessel`), which uses its own `bubblewrap` container. Running `pressure-vessel` directly on the host exposes `/home` and host files; nesting `pressure-vessel`'s `bwrap` inside our own `bwrap --unshare-all` can conflict with unprivileged user namespaces and Ubuntu AppArmor restrictions.

## Decision
1. **Single Outer `bwrap` Owned by `proton-cage`:**
   - `proton-cage` constructs the entire sandbox mount namespace directly (`--unshare-all --die-with-parent --new-session --clearenv`), mirroring Ubuntu's usrmerge `/usr` read-only and mounting only `/home/cage`, `/cage/prefix` (RW), `/cage/app`, and `/cage/steam-stub` (RO).
   - **Immutable Proton Overlay (`--tmpfs /cage/proton` + read-only child binds):** Valve's `proton` script opens `<proton>/dist.lock` for writing during `do_steampipe_fixups()`. Mounting `/cage/proton` as an ephemeral `tmpfs` and layering each real file/subdirectory of Proton read-only on top (omitting `dist.lock` and `__pycache__`) lets Proton acquire its lock in RAM while keeping the host Steam Proton installation 100% immutable.
   - `proton` is loaded as a Python module inside the sandbox so we run Valve's full `g_session.init_session(True)` (enabling DXVK, VKD3D-Proton, DLL overrides, and in-cage shader caching under `/cage/prefix/shadercache`), then invoke `g_session.run_proc([g_proton.wine_bin, <target>])` followed by `wineserver -w` directly.
   - **Why module-level `init_session(True)` instead of `waitforexitandrun` or `runinprefix`:**
     - `waitforexitandrun` routes through `C:\windows\system32\steam.exe` (`lsteamclient`), which aborts with `steamclient_main.c:375` when isolated from a live Steam client.
     - `runinprefix` calls `init_session(False)`, which skips DXVK/VKD3D setup and falls back to WineD3D (OpenGL), breaking modern DX11/DX12 shaders.
     - Calling `init_session(True)` + `wine_bin` + `wineserver -w` delivers full hardware Vulkan/DXVK/VKD3D rendering with zero Steam client dependency and clean write flushes on exit.
   - **Automatic Display Fallback:** `proton_supports_wayland()` inspects the Proton script for `PROTON_ENABLE_WAYLAND`; builds without native Wayland support (such as official Steam `Proton - Experimental`) automatically fall back to `compat` display cleanly without silent startup failures.
2. **Kernel-Enforced `Z:\` Containment:**
   - Wine maps Linux paths via `dosdevices/z: -> /` so Proton can launch `/cage/app/<exe>`. Rather than relying on fragile Wine-level policy to hide host files, the kernel mount namespace ensures host `/home/<user>`, `~/.ssh`, host `/tmp`, and host `/run/user` **do not exist at all** under `/` inside the sandbox.

## Consequences
- **Positive:** Zero nested `bwrap` failures, 100% auditable mount table, zero writes to real Steam directories, works even when Sniper is not pre-installed.
- **Negative:** Relies on host `/usr` shared libraries (glibc, Vulkan, 32-bit multiarch libs). If a specific game or Proton build requires Sniper's bundled 32-bit libraries that aren't present on Ubuntu host, we can mount Sniper's runtime `files/` read-only inside our single `bwrap` in a follow-up update.

## Revisit Triggers
- If the Milestone 1 live `proton-cage test-run --cmd-smoke` spike reveals missing 32-bit/runtime libraries on Ubuntu 26.04 without mounting Sniper's runtime libraries.
