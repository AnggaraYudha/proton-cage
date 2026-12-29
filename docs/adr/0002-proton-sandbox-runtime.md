# ADR 0002: Direct Steam Proton Execution Inside `bwrap`

- **Status:** Accepted (verified live on Ubuntu 26.04 with `Proton - Experimental` 11.0-100 + `fsync`)
- **Date:** 2026-12-29

## Context
Steam normally launches modern Proton builds through **Steam Linux Runtime 3.0 (Sniper)** (`pressure-vessel`), which uses its own `bubblewrap` container. Running `pressure-vessel` directly on the host exposes `/home` and host files; nesting `pressure-vessel`'s `bwrap` inside our own `bwrap --unshare-all` can conflict with unprivileged user namespaces and Ubuntu AppArmor restrictions.

## Decision
1. **Single Outer `bwrap` Owned by `proton-cage`:**
   - `proton-cage` constructs the entire sandbox mount namespace directly (`--unshare-all --die-with-parent --new-session --clearenv`), mirroring Ubuntu's usrmerge `/usr` read-only and mounting only `/home/cage`, `/cage/prefix` (RW), `/cage/app`, and `/cage/steam-stub` (RO).
   - **Immutable Proton Overlay (`--tmpfs /cage/proton` + read-only child binds):** Valve's `proton` script opens `<proton>/dist.lock` for writing during `do_steampipe_fixups()`. Mounting `/cage/proton` as an ephemeral `tmpfs` and layering each real file/subdirectory of Proton read-only on top (omitting `dist.lock` and `__pycache__`) lets Proton acquire its lock in RAM while keeping the host Steam Proton installation 100% immutable.
   - `proton` is invoked directly via `/usr/bin/python3 /cage/proton/proton waitforexitandrun <target>` with `STEAM_COMPAT_DATA_PATH=/cage/prefix`, `STEAM_COMPAT_CLIENT_INSTALL_PATH=/cage/steam-stub`, and `SteamAppId=0`. Using `waitforexitandrun` guarantees `wineserver` flushes writes and exits cleanly before teardown/unmount.
2. **Kernel-Enforced `Z:\` Containment:**
   - Wine maps Linux paths via `dosdevices/z: -> /` so Proton can launch `/cage/app/<exe>`. Rather than relying on fragile Wine-level policy to hide host files, the kernel mount namespace ensures host `/home/<user>`, `~/.ssh`, host `/tmp`, and host `/run/user` **do not exist at all** under `/` inside the sandbox.

## Consequences
- **Positive:** Zero nested `bwrap` failures, 100% auditable mount table, zero writes to real Steam directories, works even when Sniper is not pre-installed.
- **Negative:** Relies on host `/usr` shared libraries (glibc, Vulkan, 32-bit multiarch libs). If a specific game or Proton build requires Sniper's bundled 32-bit libraries that aren't present on Ubuntu host, we can mount Sniper's runtime `files/` read-only inside our single `bwrap` in a follow-up update.

## Revisit Triggers
- If the Milestone 1 live `proton-cage test-run --cmd-smoke` spike reveals missing 32-bit/runtime libraries on Ubuntu 26.04 without mounting Sniper's runtime libraries.
