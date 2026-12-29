"""Unit tests verifying bubblewrap (`bwrap`) sandbox security invariants."""

from __future__ import annotations

import unittest
from pathlib import Path

from proton_cage.sandbox import (
    BindMount,
    DisplayMode,
    HostRuntimeContext,
    SandboxError,
    SandboxSpec,
    build_bwrap_argv,
)


def _sample_host_ctx() -> HostRuntimeContext:
    return HostRuntimeContext(
        uid=1000,
        wayland_display="wayland-0",
        x11_display=":0",
        xauthority=Path("/run/user/1000/xauth"),
        xdg_runtime_dir=Path("/run/user/1000"),
        existing_paths=frozenset(
            {
                "/etc/fonts",
                "/etc/vulkan",
                "/etc/glvnd",
                "/dev/dri",
                "/sys/dev/char",
                "/sys/class/drm",
                "/sys/bus/pci",
                "/sys/devices/system/cpu",
                "/run/user/1000/wayland-0",
                "/run/user/1000/pipewire-0",
                "/run/user/1000/pulse/native",
                "/tmp/.X11-unix",
                "/run/user/1000/xauth",
            }
        ),
        sysfs_pci_dirs=("/sys/devices/pci0000:00",),
        resolv_conf_target=Path("/run/systemd/resolve/stub-resolv.conf"),
    )


class SandboxBuilderTests(unittest.TestCase):
    def test_default_offline_wayland_enforces_core_isolation_invariants(self) -> None:
        spec = SandboxSpec(
            cage_home=Path("/data/cages/c_1234/home"),
            command=("/usr/bin/true",),
        )
        argv = build_bwrap_argv(spec, _sample_host_ctx())

        self.assertEqual(argv[0], "bwrap")
        for required_flag in ("--unshare-all", "--die-with-parent", "--new-session", "--clearenv"):
            self.assertIn(required_flag, argv)

        # Offline by default: no --share-net and no /etc/resolv.conf bind.
        self.assertNotIn("--share-net", argv)
        self.assertNotIn("/etc/resolv.conf", argv)

        # Host /home is replaced with tmpfs + isolated /home/cage only.
        tmpfs_home_idx = argv.index("--tmpfs")
        self.assertIn("/home", argv[tmpfs_home_idx:])
        self.assertIn("/home/cage", argv)

        # Wayland mode exposes Wayland socket + PROTON_ENABLE_WAYLAND=1, NOT X11.
        self.assertIn("/run/user/1000/wayland-0", argv)
        self.assertIn("PROTON_ENABLE_WAYLAND", argv)
        self.assertNotIn("/tmp/.X11-unix", argv)
        self.assertNotIn("DISPLAY", argv)

        # GPU-enabled sandboxes include minimal read-only GPU/PCI/CPU sysfs for Vulkan/DXVK.
        for sys_path in (
            "/sys/dev/char",
            "/sys/class/drm",
            "/sys/bus/pci",
            "/sys/devices/pci0000:00",
        ):
            self.assertIn(sys_path, argv)

        # Webcam / USB / D-Bus are never bound.
        self.assertFalse(any("/dev/video" in arg for arg in argv))
        self.assertFalse(any("bus" == arg for arg in argv))

    def test_network_opt_in_adds_share_net_and_resolv_conf(self) -> None:
        spec = SandboxSpec(
            cage_home=Path("/data/home"),
            command=("/usr/bin/true",),
            allow_network=True,
        )
        argv = build_bwrap_argv(spec, _sample_host_ctx())
        self.assertIn("--share-net", argv)
        self.assertIn("/etc/resolv.conf", argv)

    def test_compat_display_mode_binds_x11_socket_and_xauthority(self) -> None:
        spec = SandboxSpec(
            cage_home=Path("/data/home"),
            command=("/usr/bin/true",),
            display_mode=DisplayMode.COMPAT,
        )
        argv = build_bwrap_argv(spec, _sample_host_ctx())
        self.assertIn("/tmp/.X11-unix", argv)
        self.assertIn("DISPLAY", argv)
        self.assertIn("/home/cage/.Xauthority", argv)
        self.assertNotIn("PROTON_ENABLE_WAYLAND", argv)

    def test_xwayland_isolated_binds_only_private_socket_never_host_x0(self) -> None:
        spec = SandboxSpec(
            cage_home=Path("/data/home"),
            command=("/usr/bin/true",),
            display_mode=DisplayMode.XWAYLAND_ISOLATED,
            private_x11_display=":7",
        )
        argv = build_bwrap_argv(spec, _sample_host_ctx())
        self.assertIn("/tmp/.X11-unix/X7", argv)
        self.assertIn(":7", argv)
        self.assertNotIn("/run/user/1000/wayland-0", argv)
        self.assertNotIn("/home/cage/.Xauthority", argv)

        bad_spec = SandboxSpec(
            cage_home=Path("/data/home"),
            command=("/usr/bin/true",),
            display_mode=DisplayMode.XWAYLAND_ISOLATED,
            private_x11_display=None,
        )
        with self.assertRaises(SandboxError):
            build_bwrap_argv(bad_spec, _sample_host_ctx())

    def test_none_display_mode_binds_no_display_sockets(self) -> None:
        spec = SandboxSpec(
            cage_home=Path("/data/home"),
            command=("/usr/bin/true",),
            display_mode=DisplayMode.NONE,
            enable_gpu=False,
            enable_audio=False,
        )
        argv = build_bwrap_argv(spec, _sample_host_ctx())
        self.assertNotIn("/run/user/1000/wayland-0", argv)
        self.assertNotIn("/tmp/.X11-unix", argv)
        self.assertNotIn("/dev/dri", argv)
        self.assertNotIn("/run/user/1000/pipewire-0", argv)

    def test_rejects_host_home_mount_and_path_traversal(self) -> None:
        ctx = _sample_host_ctx()

        bad_home = SandboxSpec(
            cage_home=Path("/data/home"),
            command=("/usr/bin/true",),
            ro_binds=(BindMount(Path("/home/anggara"), "/home/anggara"),),
        )
        with self.assertRaises(SandboxError):
            build_bwrap_argv(bad_home, ctx)

        bad_traversal = SandboxSpec(
            cage_home=Path("/data/home"),
            command=("/usr/bin/true",),
            rw_binds=(BindMount(Path("/tmp/x"), "/cage/../etc/evil", read_only=False),),
        )
        with self.assertRaises(SandboxError):
            build_bwrap_argv(bad_traversal, ctx)

        empty_cmd = SandboxSpec(cage_home=Path("/data/home"), command=())
        with self.assertRaises(SandboxError):
            build_bwrap_argv(empty_cmd, ctx)

        bad_tmpfs = SandboxSpec(
            cage_home=Path("/data/home"),
            command=("/usr/bin/true",),
            tmpfs_dirs=("/home/other",),
        )
        with self.assertRaises(SandboxError):
            build_bwrap_argv(bad_tmpfs, ctx)


if __name__ == "__main__":
    unittest.main()
