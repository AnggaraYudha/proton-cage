"""Pure bubblewrap (`bwrap`) sandbox specification and argv builder.

Enforces core host-isolation invariants deterministically before any process spawns:
- Host `/home` is never mounted; only `/home/cage` exists.
- `--unshare-all`, `--die-with-parent`, `--new-session`, and `--clearenv` are always set.
- Network (`--share-net`) is disabled by default unless explicitly opted in.
- Only explicitly allowlisted GPU, audio, and display sockets enter the sandbox.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path, PurePosixPath

_SYSTEM_ETC_RO_PATHS = (
    "/etc/alternatives",
    "/etc/fonts",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/vulkan",
    "/etc/glvnd",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/nsswitch.conf",
    "/etc/hosts",
    "/etc/localtime",
    "/etc/machine-id",
    "/etc/passwd",
    "/etc/group",
)

_GPU_DEV_PATHS = (
    "/dev/dri",
    "/dev/nvidia0",
    "/dev/nvidiactl",
    "/dev/nvidia-modeset",
    "/dev/nvidia-uvm",
    "/dev/nvidia-uvm-tools",
)

# Minimal read-only sysfs topology required by libdrm/Mesa/Vulkan/DXVK and game thread schedulers.
_GPU_SYSFS_STATIC_PATHS = (
    "/sys/dev/char",
    "/sys/class/drm",
    "/sys/bus/pci",
    "/sys/devices/system/cpu",
)


class SandboxError(ValueError):
    """Raised when a SandboxSpec violates a mandatory security invariant."""


class DisplayMode(StrEnum):
    WAYLAND = "wayland"
    XWAYLAND_ISOLATED = "xwayland-isolated"
    COMPAT = "compat"
    NONE = "none"


@dataclass(frozen=True)
class BindMount:
    source: Path
    dest: str
    read_only: bool = True


@dataclass(frozen=True)
class HostRuntimeContext:
    """Immutable snapshot of host runtime paths/env used to build `bwrap` argv."""

    uid: int
    wayland_display: str | None = None
    x11_display: str | None = None
    xauthority: Path | None = None
    xdg_runtime_dir: Path | None = None
    existing_paths: frozenset[str] = field(default_factory=frozenset)
    sysfs_pci_dirs: tuple[str, ...] = ()
    resolv_conf_target: Path | None = None

    @classmethod
    def from_host(cls) -> HostRuntimeContext:
        uid = os.getuid()
        wayland_display = os.environ.get("WAYLAND_DISPLAY") or None
        x11_display = os.environ.get("DISPLAY") or None
        xauth_raw = os.environ.get("XAUTHORITY")
        xauthority = Path(xauth_raw) if xauth_raw else None

        xdg_raw = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{uid}"
        xdg_dir = Path(xdg_raw)

        sysfs_pci: list[str] = []
        sys_devices = Path("/sys/devices")
        if sys_devices.is_dir():
            for entry in sorted(sys_devices.iterdir()):
                if entry.name.startswith("pci") and entry.is_dir():
                    sysfs_pci.append(str(entry))

        probe_paths: list[str] = [
            *_SYSTEM_ETC_RO_PATHS,
            *_GPU_DEV_PATHS,
            *_GPU_SYSFS_STATIC_PATHS,
            "/tmp/.X11-unix",
        ]
        probe_paths.append(str(xdg_dir / "pipewire-0"))
        probe_paths.append(str(xdg_dir / "pulse" / "native"))
        if wayland_display:
            probe_paths.append(str(xdg_dir / wayland_display))
        if xauthority:
            probe_paths.append(str(xauthority))

        existing = frozenset(p for p in probe_paths if Path(p).exists())

        resolv = Path("/etc/resolv.conf")
        resolv_target: Path | None = None
        if resolv.exists():
            try:
                resolved = resolv.resolve()
                if resolved.is_file():
                    resolv_target = resolved
            except OSError:
                resolv_target = None

        return cls(
            uid=uid,
            wayland_display=wayland_display,
            x11_display=x11_display,
            xauthority=xauthority,
            xdg_runtime_dir=xdg_dir,
            existing_paths=existing,
            sysfs_pci_dirs=tuple(sysfs_pci),
            resolv_conf_target=resolv_target,
        )


@dataclass(frozen=True)
class SandboxSpec:
    cage_home: Path
    command: tuple[str, ...]
    rw_binds: tuple[BindMount, ...] = ()
    ro_binds: tuple[BindMount, ...] = ()
    tmpfs_dirs: tuple[str, ...] = ()
    env: Mapping[str, str] = field(default_factory=dict)
    allow_network: bool = False
    display_mode: DisplayMode = DisplayMode.WAYLAND
    private_x11_display: str | None = None
    enable_gpu: bool = True
    enable_audio: bool = True
    chdir: str = "/home/cage"


def build_bwrap_argv(
    spec: SandboxSpec,
    host: HostRuntimeContext,
    *,
    bwrap_bin: str = "bwrap",
) -> list[str]:
    """Compile a validated `SandboxSpec` into an explicit `bwrap` argv array."""
    _validate_spec(spec)

    runtime_dir = f"/run/user/{host.uid}"
    argv: list[str] = [bwrap_bin, "--unshare-all"]
    if spec.allow_network:
        argv.append("--share-net")

    # --die-with-parent prevents orphan wineserver leaks; --new-session blocks TIOCSTI;
    # --clearenv strips host tokens, SSH_AUTH_SOCK, and DBUS_SESSION_BUS_ADDRESS.
    argv.extend(["--die-with-parent", "--new-session", "--clearenv"])

    # Mirror Ubuntu's usrmerge root layout read-only so host system binaries stay immutable.
    argv.extend(
        [
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--symlink",
            "usr/sbin",
            "/sbin",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/var/tmp",
            "--tmpfs",
            "/home",
            "--bind",
            str(spec.cage_home),
            "/home/cage",
            "--dir",
            "/run",
            "--dir",
            "/run/user",
            "--dir",
            runtime_dir,
        ]
    )

    for etc_path in _SYSTEM_ETC_RO_PATHS:
        if etc_path in host.existing_paths:
            argv.extend(["--ro-bind", etc_path, etc_path])

    if spec.allow_network and host.resolv_conf_target is not None:
        argv.extend(["--ro-bind", str(host.resolv_conf_target), "/etc/resolv.conf"])

    if spec.enable_gpu:
        for dev_path in _GPU_DEV_PATHS:
            if dev_path in host.existing_paths:
                argv.extend(["--dev-bind", dev_path, dev_path])
        # Expose only GPU/PCI/CPU sysfs topology (read-only) so Mesa/Vulkan/DXVK can
        # enumerate physical GPUs without exposing host network MACs or DMI serials.
        for sys_path in _GPU_SYSFS_STATIC_PATHS:
            if sys_path in host.existing_paths:
                argv.extend(["--ro-bind", sys_path, sys_path])
        for pci_path in host.sysfs_pci_dirs:
            argv.extend(["--ro-bind", pci_path, pci_path])

    env_vars: dict[str, str] = {
        "HOME": "/home/cage",
        "USER": "cage",
        "LOGNAME": "cage",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "XDG_RUNTIME_DIR": runtime_dir,
        "XDG_CONFIG_HOME": "/home/cage/.config",
        "XDG_DATA_HOME": "/home/cage/.local/share",
        "XDG_CACHE_HOME": "/home/cage/.cache",
        "TERM": "xterm-256color",
    }

    if spec.enable_audio and host.xdg_runtime_dir is not None:
        pipewire_src = str(host.xdg_runtime_dir / "pipewire-0")
        if pipewire_src in host.existing_paths:
            argv.extend(["--bind", pipewire_src, f"{runtime_dir}/pipewire-0"])
        pulse_src = str(host.xdg_runtime_dir / "pulse" / "native")
        if pulse_src in host.existing_paths:
            argv.extend(
                [
                    "--dir",
                    f"{runtime_dir}/pulse",
                    "--bind",
                    pulse_src,
                    f"{runtime_dir}/pulse/native",
                ]
            )
            env_vars["PULSE_SERVER"] = f"unix:{runtime_dir}/pulse/native"

    _append_display_args(
        argv, env_vars, spec.display_mode, host, runtime_dir, spec.private_x11_display
    )

    # Mount caller tmpfs overlays first so subsequent ro/rw binds layer cleanly on top.
    for tmpfs_dir in spec.tmpfs_dirs:
        argv.extend(["--tmpfs", tmpfs_dir])

    for mount in spec.ro_binds:
        argv.extend(["--ro-bind", str(mount.source), mount.dest])
    for mount in spec.rw_binds:
        flag = "--ro-bind" if mount.read_only else "--bind"
        argv.extend([flag, str(mount.source), mount.dest])

    env_vars.update(spec.env)
    for key in sorted(env_vars):
        argv.extend(["--setenv", key, env_vars[key]])

    argv.extend(["--chdir", spec.chdir, "--", *spec.command])
    return argv


def _append_display_args(
    argv: list[str],
    env_vars: dict[str, str],
    mode: DisplayMode,
    host: HostRuntimeContext,
    runtime_dir: str,
    private_x11_display: str | None = None,
) -> None:
    if mode == DisplayMode.NONE:
        return

    if mode == DisplayMode.XWAYLAND_ISOLATED:
        if not private_x11_display or not private_x11_display.startswith(":"):
            raise SandboxError(
                "DisplayMode.XWAYLAND_ISOLATED requires a private X11 display (e.g. ':1')."
            )
        display_num = private_x11_display.lstrip(":").split(".", 1)[0]
        if not display_num.isdigit():
            raise SandboxError(f"Invalid private X11 display identifier: {private_x11_display!r}")
        # Bind ONLY the dedicated private Xwayland socket — never expose host /tmp/.X11-unix/X0.
        socket_path = f"/tmp/.X11-unix/X{display_num}"
        argv.extend(["--dir", "/tmp/.X11-unix", "--bind", socket_path, socket_path])
        env_vars["DISPLAY"] = f":{display_num}"
        return

    if host.xdg_runtime_dir is not None and host.wayland_display:
        wl_src = str(host.xdg_runtime_dir / host.wayland_display)
        if wl_src in host.existing_paths:
            argv.extend(["--bind", wl_src, f"{runtime_dir}/{host.wayland_display}"])
            env_vars["WAYLAND_DISPLAY"] = host.wayland_display
            if mode == DisplayMode.WAYLAND:
                env_vars["PROTON_ENABLE_WAYLAND"] = "1"
                env_vars["XDG_SESSION_TYPE"] = "wayland"

    if mode == DisplayMode.COMPAT:
        if "/tmp/.X11-unix" in host.existing_paths:
            argv.extend(["--bind", "/tmp/.X11-unix", "/tmp/.X11-unix"])
        if host.x11_display:
            env_vars["DISPLAY"] = host.x11_display
        if host.xauthority is not None and str(host.xauthority) in host.existing_paths:
            argv.extend(["--ro-bind", str(host.xauthority), "/home/cage/.Xauthority"])
            env_vars["XAUTHORITY"] = "/home/cage/.Xauthority"


def _validate_spec(spec: SandboxSpec) -> None:
    if not spec.command:
        raise SandboxError("SandboxSpec.command must not be empty.")

    _validate_dest_path(spec.chdir, allow_home_cage_only=True)

    for tmpfs_dir in spec.tmpfs_dirs:
        _validate_dest_path(tmpfs_dir, allow_home_cage_only=True)

    for mount in (*spec.ro_binds, *spec.rw_binds):
        _validate_dest_path(mount.dest, allow_home_cage_only=True)


def _validate_dest_path(dest: str, *, allow_home_cage_only: bool) -> None:
    if not dest.startswith("/"):
        raise SandboxError(f"Sandbox destination path must be absolute: {dest!r}")

    parts = PurePosixPath(dest).parts
    if ".." in parts:
        raise SandboxError(f"Path traversal ('..') is forbidden in sandbox path: {dest!r}")

    if allow_home_cage_only and len(parts) >= 2 and parts[1] == "home":
        # Host /home must never be exposed; only /home/cage (and children) may live under /home.
        if len(parts) == 2 or parts[2] != "cage":
            raise SandboxError(
                f"Mounting into host /home is forbidden (only /home/cage allowed): {dest!r}"
            )
