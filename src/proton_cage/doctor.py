"""Host environment diagnostics (`proton-cage doctor`).

Uses a Ports-and-Adapters split: `HostProbe` defines the OS boundary so
`run_doctor()` stays pure and deterministically unit-testable.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Protocol


class CheckStatus(StrEnum):
    OK = "OK"
    WARN = "WARN"
    FAIL = "FAIL"


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: CheckStatus
    detail: str
    hint: str = ""


@dataclass(frozen=True)
class DoctorReport:
    checks: tuple[CheckResult, ...]

    @property
    def ok(self) -> bool:
        return all(c.status != CheckStatus.FAIL for c in self.checks)


class HostProbe(Protocol):
    """Port abstracting host OS inspection for environment diagnostics."""

    def python_version(self) -> tuple[int, int, int]: ...
    def which(self, command: str) -> str | None: ...
    def bwrap_smoke_test(self) -> tuple[bool, str]: ...
    def apparmor_restricts_userns(self) -> bool | None: ...
    def session_type(self) -> str: ...
    def find_steam_root(self) -> Path | None: ...
    def list_proton_builds(self, steam_root: Path) -> list[str]: ...
    def has_sniper_runtime(self, steam_root: Path) -> bool: ...


class SystemHostProbe:
    """Concrete adapter inspecting the real Linux host."""

    _STEAM_CANDIDATES = (
        Path(".local/share/Steam"),
        Path(".steam/steam"),
        Path(".steam/debian-installation"),
    )

    def python_version(self) -> tuple[int, int, int]:
        v = sys.version_info
        return (v.major, v.minor, v.micro)

    def which(self, command: str) -> str | None:
        return shutil.which(command)

    def bwrap_smoke_test(self) -> tuple[bool, str]:
        bwrap = self.which("bwrap")
        true_bin = self.which("true") or "/usr/bin/true"
        if not bwrap:
            return (False, "bwrap binary not found")
        try:
            proc = subprocess.run(
                [bwrap, "--unshare-all", "--ro-bind", "/", "/", "--", true_bin],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except OSError as exc:
            return (False, str(exc))
        if proc.returncode == 0:
            return (True, "unprivileged namespace creation succeeded")
        stderr = (proc.stderr or proc.stdout).strip()
        return (False, stderr or f"exited with code {proc.returncode}")

    def apparmor_restricts_userns(self) -> bool | None:
        sysctl_path = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        try:
            raw = sysctl_path.read_text(encoding="utf-8").strip()
        except OSError:
            return None
        return raw == "1"

    def session_type(self) -> str:
        return os.environ.get("XDG_SESSION_TYPE", "unknown").lower()

    def find_steam_root(self) -> Path | None:
        home = Path.home()
        for rel in self._STEAM_CANDIDATES:
            candidate = (home / rel).resolve()
            if (candidate / "steamapps").is_dir():
                return candidate
        return None

    def list_proton_builds(self, steam_root: Path) -> list[str]:
        builds: list[str] = []
        common_dir = steam_root / "steamapps" / "common"
        if common_dir.is_dir():
            for entry in sorted(common_dir.iterdir()):
                if entry.is_dir() and (entry / "proton").is_file():
                    builds.append(entry.name)

        compat_dir = steam_root / "compatibilitytools.d"
        if compat_dir.is_dir():
            for entry in sorted(compat_dir.iterdir()):
                if entry.is_dir() and (entry / "proton").is_file():
                    builds.append(f"{entry.name} (custom)")
        return builds

    def has_sniper_runtime(self, steam_root: Path) -> bool:
        sniper = steam_root / "steamapps" / "common" / "SteamLinuxRuntime_sniper"
        return (sniper / "_v2-entry-point").is_file() or sniper.is_dir()


def run_doctor(probe: HostProbe) -> DoctorReport:
    """Evaluate host readiness against proton-cage security and runtime requirements."""
    checks: list[CheckResult] = [
        _check_python(probe),
        _check_bwrap(probe),
        _check_display(probe),
        *_check_steam_and_proton(probe),
        _check_archives(probe),
        _check_vault_tools(probe),
    ]
    return DoctorReport(checks=tuple(checks))


def _check_python(probe: HostProbe) -> CheckResult:
    major, minor, micro = probe.python_version()
    version_str = f"{major}.{minor}.{micro}"
    if (major, minor) >= (3, 12):
        return CheckResult("python", CheckStatus.OK, f"Python {version_str}")
    return CheckResult(
        "python",
        CheckStatus.FAIL,
        f"Python {version_str} is below minimum 3.12",
        hint="Install Python 3.12+ (Ubuntu 24.04/26.04 ships compatible Python by default).",
    )


def _check_bwrap(probe: HostProbe) -> CheckResult:
    bwrap_path = probe.which("bwrap")
    if not bwrap_path:
        return CheckResult(
            "bwrap",
            CheckStatus.FAIL,
            "bubblewrap (bwrap) not installed",
            hint="sudo apt install bubblewrap",
        )

    smoke_ok, smoke_msg = probe.bwrap_smoke_test()
    if smoke_ok:
        return CheckResult("bwrap", CheckStatus.OK, f"{bwrap_path} ({smoke_msg})")

    # Ubuntu 24.04+ restricts unprivileged userns unless an AppArmor profile permits bwrap.
    hint = "Verify bwrap can create user namespaces on this host."
    if probe.apparmor_restricts_userns():
        hint = (
            "Ubuntu apparmor_restrict_unprivileged_userns=1 is active; ensure the "
            "bubblewrap AppArmor profile is installed/loaded (sudo apt reinstall bubblewrap)."
        )
    return CheckResult(
        "bwrap",
        CheckStatus.FAIL,
        f"{bwrap_path} smoke test failed: {smoke_msg}",
        hint=hint,
    )


def _check_display(probe: HostProbe) -> CheckResult:
    session = probe.session_type()
    has_xwayland = probe.which("Xwayland") is not None
    has_gamescope = probe.which("gamescope") is not None

    fallbacks = []
    if has_xwayland:
        fallbacks.append("Xwayland")
    if has_gamescope:
        fallbacks.append("gamescope")
    fallback_note = ", ".join(fallbacks) if fallbacks else "none detected"

    if session == "wayland":
        return CheckResult(
            "display",
            CheckStatus.OK,
            f"Wayland session (isolated fallback available: {fallback_note})",
        )
    return CheckResult(
        "display",
        CheckStatus.WARN,
        f"Session type is '{session}' (fallback tools: {fallback_note})",
        hint="Wayland is recommended for strongest window/clipboard isolation.",
    )


def _check_steam_and_proton(probe: HostProbe) -> list[CheckResult]:
    steam_root = probe.find_steam_root()
    if not steam_root:
        return [
            CheckResult(
                "steam",
                CheckStatus.FAIL,
                "Native Steam directory not found (~/.local/share/Steam or ~/.steam/steam)",
                hint="Install native Steam and download at least one Proton build via Steam.",
            )
        ]

    results = [CheckResult("steam", CheckStatus.OK, str(steam_root))]

    builds = probe.list_proton_builds(steam_root)
    if builds:
        results.append(
            CheckResult("proton", CheckStatus.OK, f"Found {len(builds)}: {', '.join(builds)}")
        )
    else:
        results.append(
            CheckResult(
                "proton",
                CheckStatus.FAIL,
                "No Steam Proton builds found",
                hint=(
                    "Open Steam -> Library (Tools) and install Proton Experimental or Proton 9/10."
                ),
            )
        )

    if probe.has_sniper_runtime(steam_root):
        results.append(
            CheckResult("steam-runtime", CheckStatus.OK, "Steam Linux Runtime 3.0 (sniper) present")
        )
    else:
        results.append(
            CheckResult(
                "steam-runtime",
                CheckStatus.WARN,
                "Steam Linux Runtime 3.0 (sniper) not found",
                hint=(
                    "Modern Proton builds require 'Steam Linux Runtime 3.0 (sniper)' "
                    "in Steam Tools."
                ),
            )
        )
    return results


def _check_archives(probe: HostProbe) -> CheckResult:
    has_unzip = probe.which("unzip") is not None
    has_7z = probe.which("7z") is not None
    if has_unzip and has_7z:
        return CheckResult("archives", CheckStatus.OK, "unzip and 7z available (.zip/.7z/.rar)")
    if has_unzip:
        return CheckResult(
            "archives",
            CheckStatus.WARN,
            "unzip available (.zip only); 7z not installed",
            hint="Optional for .7z/.rar support: sudo apt install 7zip",
        )
    return CheckResult(
        "archives",
        CheckStatus.WARN,
        "Neither unzip nor 7z found (Python zipfile still works for .zip)",
        hint="sudo apt install unzip 7zip",
    )


def _check_vault_tools(probe: HostProbe) -> CheckResult:
    missing_pkgs: list[str] = []
    if probe.which("gocryptfs") is None:
        missing_pkgs.append("gocryptfs")
    if probe.which("fusermount3") is None and probe.which("fusermount") is None:
        missing_pkgs.append("fuse3")
    if probe.which("secret-tool") is None:
        missing_pkgs.append("libsecret-tools")

    if not missing_pkgs:
        return CheckResult("vault", CheckStatus.OK, "gocryptfs, fusermount3, and secret-tool ready")
    return CheckResult(
        "vault",
        CheckStatus.WARN,
        f"Optional encrypted vault tools missing: {', '.join(missing_pkgs)}",
        hint=(
            "Required for hidden encrypted vault (Milestone 4): "
            f"sudo apt install {' '.join(missing_pkgs)}"
        ),
    )


def format_report(report: DoctorReport) -> str:
    """Render a DoctorReport into a clean human-readable summary."""
    lines: list[str] = ["proton-cage environment diagnostics:"]
    for check in report.checks:
        badge = f"[{check.status.value:4s}]"
        lines.append(f"  {badge} {check.name:<14s} {check.detail}")
        if check.hint:
            lines.append(f"         {'':14s} -> {check.hint}")

    summary = (
        "All required checks passed."
        if report.ok
        else "One or more required checks failed. See hints above."
    )
    lines.append("")
    lines.append(summary)
    return "\n".join(lines)
