"""Unit tests for runner orchestration (probe parsing and Proton sandbox wiring)."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

from proton_cage.proton import ProtonBuild
from proton_cage.registry import CageRegistry
from proton_cage.runner import (
    build_proton_sandbox_spec,
    exec_in_cage,
    format_probe_result,
    run_cage,
    run_ephemeral_proton,
    run_sandbox_probe,
)
from proton_cage.sandbox import DisplayMode, HostRuntimeContext


class FakeExecutor:
    def __init__(self, stdout: str = "", stderr: str = "", returncode: int = 0) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode
        self.recorded_argvs: list[list[str]] = []

    def run_capture(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        self.recorded_argvs.append(list(argv))
        return subprocess.CompletedProcess(
            args=list(argv),
            returncode=self.returncode,
            stdout=self.stdout,
            stderr=self.stderr,
        )

    def run_interactive(self, argv: Sequence[str], *, stdin_text: str | None = None) -> int:
        self.recorded_argvs.append(list(argv))
        return self.returncode


class RunnerTests(unittest.TestCase):
    def test_build_proton_sandbox_spec_isolates_steam_paths(self) -> None:
        proton = ProtonBuild("Proton - Experimental", Path("/steam/Proton - Experimental"))
        spec = build_proton_sandbox_spec(
            proton_build=proton,
            cage_home=Path("/cage/home"),
            prefix_dir=Path("/cage/prefix"),
            steam_stub_dir=Path("/cage/stub"),
            target_in_sandbox="/cage/app/game.exe",
            app_dir=Path("/downloads/game"),
            app_read_only=True,
            allow_network=False,
            display_mode=DisplayMode.WAYLAND,
        )

        self.assertEqual(spec.env["STEAM_COMPAT_DATA_PATH"], "/cage/prefix")
        self.assertEqual(spec.env["STEAM_COMPAT_CLIENT_INSTALL_PATH"], "/cage/steam-stub")
        self.assertEqual(spec.env["SteamAppId"], "0")
        self.assertEqual(spec.command[0:2], ("/usr/bin/python3", "-c"))
        self.assertIn("init_session(True)", spec.command[2])
        self.assertIn("wineserver", spec.command[2])
        self.assertEqual(spec.command[3], "/cage/app/game.exe")
        self.assertEqual(spec.env["DXVK_STATE_CACHE_PATH"], "/cage/prefix/shadercache")
        self.assertEqual(spec.chdir, "/cage/app")

    def test_run_sandbox_probe_parses_json_results(self) -> None:
        payload = json.dumps(
            [
                {"name": "home_isolated", "passed": True, "detail": "HOME='/home/cage'"},
                {"name": "network_policy", "passed": True, "detail": "blocked"},
            ]
        )
        fake = FakeExecutor(stdout=payload, returncode=0)
        result = run_sandbox_probe(
            allow_network=False,
            host_ctx=HostRuntimeContext(uid=1000),
            executor=fake,
            host_home=Path("/home/realuser"),
        )

        self.assertTrue(result.ok)
        self.assertEqual(len(result.checks), 2)
        self.assertNotIn("--share-net", fake.recorded_argvs[0])
        self.assertIn("[PASS] home_isolated", format_probe_result(result))

    def test_run_ephemeral_proton_cmd_smoke_invokes_bwrap_and_proton(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            steam_root = Path(tmp) / "steam"
            proton_dir = steam_root / "steamapps" / "common" / "Proton - Experimental"
            proton_dir.mkdir(parents=True)
            (proton_dir / "proton").write_text("#!/usr/bin/env python3\n", encoding="utf-8")

            class SmokeFakeExecutor(FakeExecutor):
                def run_interactive(self, argv: Sequence[str]) -> int:
                    rc = super().run_interactive(argv)
                    # Simulate Windows cmd.exe writing C:\smoke.txt inside the bound prefix dir.
                    prefix_idx = argv.index("/cage/prefix")
                    host_prefix = Path(argv[prefix_idx - 1])
                    smoke = host_prefix / "pfx" / "drive_c" / "smoke.txt"
                    smoke.parent.mkdir(parents=True, exist_ok=True)
                    smoke.write_text("PROTON_CAGE_SMOKE_OK\r\n", encoding="utf-8")
                    return rc

            fake = SmokeFakeExecutor(returncode=0)
            rc = run_ephemeral_proton(
                exe_path=None,
                cmd_smoke=True,
                host_ctx=HostRuntimeContext(uid=1000),
                executor=fake,
                steam_root=steam_root,
            )

        self.assertEqual(rc, 0)
        argv = fake.recorded_argvs[0]
        self.assertEqual(argv[0], "bwrap")
        self.assertIn("--unshare-all", argv)
        self.assertTrue(any("runinprefix" in arg for arg in argv))
        self.assertIn("cmd.exe", argv)
        self.assertTrue(any("PROTON_CAGE_SMOKE_OK" in arg for arg in argv))
        # Proton root uses ephemeral tmpfs + read-only child binds so dist.lock works in RAM.
        self.assertIn("/cage/proton", argv)
        self.assertIn("/cage/proton/proton", argv)
        self.assertLess(argv.index("/cage/proton"), argv.index("/cage/proton/proton"))

    def test_run_cage_uses_saved_defaults_and_respects_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            steam_root = root / "steam"
            proton_dir = steam_root / "steamapps" / "common" / "Proton - Experimental"
            proton_dir.mkdir(parents=True)
            (proton_dir / "proton").write_text("#!/usr/bin/env python3\n", encoding="utf-8")

            reg = CageRegistry(root / "cages", root / "archived-saves")
            cage = reg.create_cage("Portable", network=False, main_exe="app/bin/app.exe")
            (cage.app_dir / "bin").mkdir(parents=True)
            (cage.app_dir / "bin" / "app.exe").write_bytes(b"MZ")

            fake = FakeExecutor(returncode=0)
            rc = run_cage(
                cage,
                network_override=True,
                extra_args=("--windowed",),
                host_ctx=HostRuntimeContext(uid=1000),
                executor=fake,
                steam_root=steam_root,
            )

        self.assertEqual(rc, 0)
        argv = fake.recorded_argvs[0]
        self.assertIn("--share-net", argv)
        self.assertIn("/cage/app/bin/app.exe", argv)
        self.assertIn("--windowed", argv)
        # Working directory is set to the executable's parent dir inside the sandbox.
        chdir_idx = argv.index("--chdir")
        self.assertEqual(argv[chdir_idx + 1], "/cage/app/bin")
        # Proton script without PROTON_ENABLE_WAYLAND automatically falls back to compat.
        self.assertNotIn("PROTON_ENABLE_WAYLAND", argv)

    def test_run_cage_keeps_wayland_when_proton_supports_it_and_retries_on_quick_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            steam_root = root / "steam"
            proton_dir = steam_root / "steamapps" / "common" / "GE-Proton9-20"
            proton_dir.mkdir(parents=True)
            (proton_dir / "proton").write_text(
                "#!/usr/bin/env python3\n# supports PROTON_ENABLE_WAYLAND\n",
                encoding="utf-8",
            )

            reg = CageRegistry(root / "cages", root / "archived-saves")
            cage = reg.create_cage("WaylandApp", network=False, main_exe="app/game.exe")
            (cage.app_dir / "game.exe").write_bytes(b"MZ")

            class FailThenPassExecutor(FakeExecutor):
                def run_interactive(self, argv: Sequence[str]) -> int:
                    self.recorded_argvs.append(list(argv))
                    return 1 if len(self.recorded_argvs) == 1 else 0

            fake = FailThenPassExecutor()
            ctx = HostRuntimeContext(
                uid=1000,
                wayland_display="wayland-0",
                x11_display=":0",
                xdg_runtime_dir=Path("/run/user/1000"),
                existing_paths=frozenset({"/run/user/1000/wayland-0", "/tmp/.X11-unix"}),
            )
            rc = run_cage(cage, host_ctx=ctx, executor=fake, steam_root=steam_root)

        self.assertEqual(rc, 0)
        self.assertEqual(len(fake.recorded_argvs), 2)
        self.assertIn("PROTON_ENABLE_WAYLAND", fake.recorded_argvs[0])
        self.assertNotIn("PROTON_ENABLE_WAYLAND", fake.recorded_argvs[1])
        self.assertIn("/tmp/.X11-unix", fake.recorded_argvs[1])

    def test_exec_in_cage_mounts_external_installer_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            steam_root = root / "steam"
            proton_dir = steam_root / "steamapps" / "common" / "Proton - Experimental"
            proton_dir.mkdir(parents=True)
            (proton_dir / "proton").write_text("#!/usr/bin/env python3\n", encoding="utf-8")

            installer_dir = root / "downloaded_installer"
            (installer_dir / "_Redist").mkdir(parents=True)
            setup_exe = installer_dir / "_Redist" / "vcredist_x64.exe"
            setup_exe.write_bytes(b"MZ")

            reg = CageRegistry(root / "cages", root / "archived-saves")
            cage = reg.create_cage("InstallerCage")

            fake = FakeExecutor(returncode=0)
            rc = exec_in_cage(
                cage,
                str(setup_exe),
                mount_ro_dir=installer_dir,
                host_ctx=HostRuntimeContext(uid=1000),
                executor=fake,
                steam_root=steam_root,
            )

        self.assertEqual(rc, 0)
        argv = fake.recorded_argvs[0]
        ro_idx = argv.index("/cage/installer")
        self.assertEqual(argv[ro_idx - 2], "--ro-bind")
        self.assertEqual(argv[ro_idx - 1], str(installer_dir.resolve()))
        self.assertIn("/cage/installer/_Redist/vcredist_x64.exe", argv)


if __name__ == "__main__":
    unittest.main()
