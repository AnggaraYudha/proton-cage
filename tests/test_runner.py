"""Unit tests for runner orchestration (probe parsing and Proton sandbox wiring)."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

from proton_cage.proton import ProtonBuild
from proton_cage.runner import (
    build_proton_sandbox_spec,
    format_probe_result,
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

    def run_interactive(self, argv: Sequence[str]) -> int:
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
        self.assertEqual(
            spec.command,
            ("/usr/bin/python3", "/cage/proton/proton", "waitforexitandrun", "/cage/app/game.exe"),
        )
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
        self.assertIn("waitforexitandrun", argv)
        self.assertIn("cmd.exe", argv)
        self.assertTrue(any("PROTON_CAGE_SMOKE_OK" in arg for arg in argv))
        # Proton root uses ephemeral tmpfs + read-only child binds so dist.lock works in RAM.
        self.assertIn("/cage/proton", argv)
        self.assertIn("/cage/proton/proton", argv)
        self.assertLess(argv.index("/cage/proton"), argv.index("/cage/proton/proton"))


if __name__ == "__main__":
    unittest.main()
