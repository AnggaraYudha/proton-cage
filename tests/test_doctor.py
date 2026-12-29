"""Unit tests for host environment diagnostics (`proton-cage doctor`)."""

from __future__ import annotations

import io
import unittest
from contextlib import redirect_stdout
from dataclasses import dataclass, field
from pathlib import Path

from proton_cage import cli
from proton_cage.doctor import CheckStatus, format_report, run_doctor


@dataclass
class FakeHostProbe:
    """In-memory fake implementing HostProbe for deterministic unit tests."""

    py_ver: tuple[int, int, int] = (3, 14, 4)
    binaries: dict[str, str] = field(
        default_factory=lambda: {
            "bwrap": "/usr/bin/bwrap",
            "Xwayland": "/usr/bin/Xwayland",
            "unzip": "/usr/bin/unzip",
            "7z": "/usr/bin/7z",
            "gocryptfs": "/usr/bin/gocryptfs",
            "fusermount3": "/usr/bin/fusermount3",
            "secret-tool": "/usr/bin/secret-tool",
        }
    )
    bwrap_smoke: tuple[bool, str] = (True, "unprivileged namespace creation succeeded")
    apparmor_userns: bool | None = True
    session: str = "wayland"
    steam_root: Path | None = Path("/home/test/.local/share/Steam")
    proton_builds: list[str] = field(
        default_factory=lambda: ["Proton - Experimental", "Proton 9.0"]
    )
    sniper_present: bool = True

    def python_version(self) -> tuple[int, int, int]:
        return self.py_ver

    def which(self, command: str) -> str | None:
        return self.binaries.get(command)

    def bwrap_smoke_test(self) -> tuple[bool, str]:
        return self.bwrap_smoke

    def apparmor_restricts_userns(self) -> bool | None:
        return self.apparmor_userns

    def session_type(self) -> str:
        return self.session

    def find_steam_root(self) -> Path | None:
        return self.steam_root

    def list_proton_builds(self, steam_root: Path) -> list[str]:
        return list(self.proton_builds)

    def has_sniper_runtime(self, steam_root: Path) -> bool:
        return self.sniper_present

    def vault_is_mounted(self) -> bool:
        return False


class DoctorTests(unittest.TestCase):
    def test_healthy_host_passes_all_checks(self) -> None:
        report = run_doctor(FakeHostProbe())
        self.assertTrue(report.ok)
        self.assertTrue(all(c.status == CheckStatus.OK for c in report.checks))

    def test_missing_bwrap_fails_with_install_hint(self) -> None:
        probe = FakeHostProbe()
        del probe.binaries["bwrap"]

        report = run_doctor(probe)
        self.assertFalse(report.ok)
        bwrap_check = next(c for c in report.checks if c.name == "bwrap")
        self.assertEqual(bwrap_check.status, CheckStatus.FAIL)
        self.assertIn("apt install bubblewrap", bwrap_check.hint)

    def test_bwrap_smoke_failure_mentions_apparmor_when_restricted(self) -> None:
        probe = FakeHostProbe(
            bwrap_smoke=(False, "bwrap: setting up uid map: Permission denied"),
            apparmor_userns=True,
        )

        report = run_doctor(probe)
        self.assertFalse(report.ok)
        bwrap_check = next(c for c in report.checks if c.name == "bwrap")
        self.assertEqual(bwrap_check.status, CheckStatus.FAIL)
        self.assertIn("apparmor_restrict_unprivileged_userns=1", bwrap_check.hint)

    def test_missing_optional_tools_warns_without_failing(self) -> None:
        probe = FakeHostProbe()
        for optional in ("gocryptfs", "secret-tool", "7z"):
            probe.binaries.pop(optional, None)

        report = run_doctor(probe)
        self.assertTrue(report.ok)
        statuses = {c.name: c.status for c in report.checks}
        self.assertEqual(statuses["archives"], CheckStatus.WARN)
        self.assertEqual(statuses["vault"], CheckStatus.WARN)

    def test_missing_steam_fails(self) -> None:
        probe = FakeHostProbe(steam_root=None)
        report = run_doctor(probe)
        self.assertFalse(report.ok)
        steam_check = next(c for c in report.checks if c.name == "steam")
        self.assertEqual(steam_check.status, CheckStatus.FAIL)

    def test_missing_proton_builds_fails(self) -> None:
        probe = FakeHostProbe(proton_builds=[])
        report = run_doctor(probe)
        self.assertFalse(report.ok)
        proton_check = next(c for c in report.checks if c.name == "proton")
        self.assertEqual(proton_check.status, CheckStatus.FAIL)

    def test_cli_doctor_returns_exit_code_and_formats_output(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["doctor"], probe=FakeHostProbe())
        self.assertEqual(rc, 0)
        self.assertIn("All required checks passed.", buf.getvalue())

        buf_fail = io.StringIO()
        with redirect_stdout(buf_fail):
            rc_fail = cli.main(["doctor"], probe=FakeHostProbe(steam_root=None))
        self.assertEqual(rc_fail, 1)
        self.assertIn("[FAIL]", buf_fail.getvalue())

    def test_format_report_includes_hints(self) -> None:
        report = run_doctor(FakeHostProbe(sniper_present=False))
        rendered = format_report(report)
        self.assertIn("Steam Linux Runtime 3.0", rendered)
        self.assertIn("->", rendered)


if __name__ == "__main__":
    unittest.main()
