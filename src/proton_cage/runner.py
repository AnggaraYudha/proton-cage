"""Orchestration layer for running sandbox probes and direct Steam Proton executions."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from proton_cage.proton import (
    ProtonBuild,
    discover_steam_environment,
    find_steam_root,
    select_proton,
)
from proton_cage.sandbox import (
    BindMount,
    DisplayMode,
    HostRuntimeContext,
    SandboxSpec,
    build_bwrap_argv,
)

# Executed inside `bwrap` by `proton-cage probe` to verify isolation from the inside out.
_PROBE_SCRIPT = r"""
import json, os, socket, sys

host_home = sys.argv[1]
expect_net = sys.argv[2] == "1"

results = []

def record(name, passed, detail):
    results.append({"name": name, "passed": bool(passed), "detail": detail})

home_env = os.environ.get("HOME", "")
host_home_exists = os.path.exists(host_home)
record(
    "home_isolated",
    home_env == "/home/cage" and not host_home_exists,
    f"HOME={home_env!r}, host_home_visible={host_home_exists}",
)

ssh_exists = os.path.exists(os.path.join(host_home, ".ssh"))
record("ssh_blocked", not ssh_exists, f"host_ssh_visible={ssh_exists}")

leaked = [
    k for k in ("DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK", "AWS_SECRET_ACCESS_KEY")
    if k in os.environ
]
record("env_cleared", len(leaked) == 0, f"leaked_vars={leaked}")

webcam_exists = os.path.exists("/dev/video0")
record("webcam_blocked", not webcam_exists, f"dev_video0_visible={webcam_exists}")

try:
    with open("/usr/.proton_cage_ro_test", "w", encoding="utf-8") as fh:
        fh.write("x")
    usr_ro = False
    usr_detail = "unexpectedly writable"
except OSError as exc:
    usr_ro = True
    usr_detail = f"blocked ({exc.strerror or exc.__class__.__name__})"
record("usr_readonly", usr_ro, usr_detail)

net_reachable = False
net_detail = ""
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    sock.settimeout(1.5)
    sock.connect(("1.1.1.1", 53))
    net_reachable = True
    net_detail = "route available"
except OSError as exc:
    net_reachable = False
    net_detail = f"blocked ({exc.strerror or exc.__class__.__name__})"
finally:
    sock.close()

record(
    "network_policy",
    net_reachable == expect_net,
    f"expected_net={expect_net}, {net_detail}",
)

print(json.dumps(results))
sys.exit(0 if all(r["passed"] for r in results) else 1)
"""


@dataclass(frozen=True)
class ProbeCheck:
    name: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class ProbeResult:
    checks: tuple[ProbeCheck, ...]
    returncode: int
    raw_error: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and bool(self.checks) and all(c.passed for c in self.checks)


class CommandExecutor(Protocol):
    """Port abstracting subprocess execution for deterministic testing."""

    def run_capture(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]: ...
    def run_interactive(self, argv: Sequence[str]) -> int: ...


class SubprocessExecutor:
    """Concrete subprocess adapter (strictly `shell=False`)."""

    def run_capture(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    def run_interactive(self, argv: Sequence[str]) -> int:
        proc = subprocess.run(list(argv), check=False)
        return proc.returncode


def build_proton_sandbox_spec(
    *,
    proton_build: ProtonBuild,
    cage_home: Path,
    prefix_dir: Path,
    steam_stub_dir: Path,
    target_in_sandbox: str,
    target_args: Sequence[str] = (),
    app_dir: Path | None = None,
    app_read_only: bool = True,
    allow_network: bool = False,
    display_mode: DisplayMode = DisplayMode.WAYLAND,
) -> SandboxSpec:
    """Construct a `SandboxSpec` for direct Steam Proton execution with zero Steam footprint."""
    tmpfs_dirs: list[str] = []
    ro_binds: list[BindMount] = [
        BindMount(source=steam_stub_dir, dest="/cage/steam-stub", read_only=True),
    ]
    proton_entries = _proton_ro_overlay_binds(proton_build.path)
    if proton_entries:
        # Proton acquires `/cage/proton/dist.lock` for writing on every startup.
        # Layering read-only child binds over an ephemeral tmpfs keeps host Steam
        # 100% immutable while allowing dist.lock and __pycache__ writes in RAM.
        tmpfs_dirs.append("/cage/proton")
        ro_binds.extend(proton_entries)
    else:
        ro_binds.append(BindMount(source=proton_build.path, dest="/cage/proton", read_only=True))

    rw_binds: list[BindMount] = [
        BindMount(source=prefix_dir, dest="/cage/prefix", read_only=False),
    ]

    chdir = "/cage/prefix"
    if app_dir is not None:
        mount = BindMount(source=app_dir, dest="/cage/app", read_only=app_read_only)
        if app_read_only:
            ro_binds.append(mount)
        else:
            rw_binds.append(mount)
        chdir = "/cage/app"

    # Point Steam compatibility env vars at the isolated cage prefix and read-only stub
    # so Proton never touches ~/.local/share/Steam or registers non-Steam shortcuts.
    env: dict[str, str] = {
        "STEAM_COMPAT_DATA_PATH": "/cage/prefix",
        "STEAM_COMPAT_CLIENT_INSTALL_PATH": "/cage/steam-stub",
        "SteamAppId": "0",
        "SteamGameId": "0",
        "PROTON_NO_ESYNC": "0",
        "PROTON_NO_FSYNC": "0",
    }

    # `waitforexitandrun` waits for wineserver to flush registry/save writes before returning,
    # preventing busy-mount errors during teardown or encrypted vault auto-lock.
    command: tuple[str, ...] = (
        "/usr/bin/python3",
        "/cage/proton/proton",
        "waitforexitandrun",
        target_in_sandbox,
        *target_args,
    )

    return SandboxSpec(
        cage_home=cage_home,
        command=command,
        ro_binds=tuple(ro_binds),
        rw_binds=tuple(rw_binds),
        tmpfs_dirs=tuple(tmpfs_dirs),
        env=env,
        allow_network=allow_network,
        display_mode=display_mode,
        enable_gpu=display_mode != DisplayMode.NONE,
        enable_audio=display_mode != DisplayMode.NONE,
        chdir=chdir,
    )


def _proton_ro_overlay_binds(proton_dir: Path) -> list[BindMount]:
    """Build read-only child mounts for `/cage/proton`, omitting ephemeral lock/cache files."""
    if not proton_dir.is_dir():
        return []
    binds: list[BindMount] = []
    for entry in sorted(proton_dir.iterdir()):
        if entry.name in ("dist.lock", "__pycache__"):
            continue
        target = entry.resolve()
        if not target.exists():
            continue
        binds.append(BindMount(source=target, dest=f"/cage/proton/{entry.name}", read_only=True))
    return binds


def run_sandbox_probe(
    *,
    allow_network: bool = False,
    host_ctx: HostRuntimeContext | None = None,
    executor: CommandExecutor | None = None,
    host_home: Path | None = None,
) -> ProbeResult:
    """Execute the live in-sandbox security self-test and parse its results."""
    ctx = host_ctx or HostRuntimeContext.from_host()
    runner = executor or SubprocessExecutor()
    real_home = str((host_home or Path.home()).resolve())

    with tempfile.TemporaryDirectory(prefix="proton-cage-probe-") as tmp:
        cage_home = Path(tmp) / "home"
        cage_home.mkdir()
        spec = SandboxSpec(
            cage_home=cage_home,
            command=(
                "/usr/bin/python3",
                "-c",
                _PROBE_SCRIPT,
                real_home,
                "1" if allow_network else "0",
            ),
            allow_network=allow_network,
            display_mode=DisplayMode.NONE,
            enable_gpu=False,
            enable_audio=False,
            chdir="/home/cage",
        )
        argv = build_bwrap_argv(spec, ctx)
        proc = runner.run_capture(argv)

    stdout = proc.stdout.strip()
    if not stdout:
        return ProbeResult(
            checks=(),
            returncode=proc.returncode or 1,
            raw_error=proc.stderr.strip() or "No output from sandbox probe.",
        )

    try:
        raw_checks = json.loads(stdout.splitlines()[-1])
        checks = tuple(
            ProbeCheck(name=item["name"], passed=bool(item["passed"]), detail=str(item["detail"]))
            for item in raw_checks
        )
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        return ProbeResult(
            checks=(),
            returncode=proc.returncode or 1,
            raw_error=f"Failed to parse probe output: {exc}\n{stdout}\n{proc.stderr}",
        )

    return ProbeResult(checks=checks, returncode=proc.returncode, raw_error=proc.stderr.strip())


def format_probe_result(result: ProbeResult) -> str:
    """Render a ProbeResult for terminal display."""
    lines = ["proton-cage sandbox isolation probe:"]
    if not result.checks:
        lines.append(f"  [FAIL] probe execution failed: {result.raw_error}")
        return "\n".join(lines)

    for check in result.checks:
        badge = "[PASS]" if check.passed else "[FAIL]"
        lines.append(f"  {badge} {check.name:<16s} {check.detail}")

    lines.append("")
    lines.append(
        "All sandbox isolation checks passed."
        if result.ok
        else "One or more sandbox isolation checks FAILED."
    )
    return "\n".join(lines)


def run_ephemeral_proton(
    *,
    exe_path: Path | None,
    cmd_smoke: bool = False,
    proton_name: str | None = None,
    allow_network: bool = False,
    display_mode: DisplayMode = DisplayMode.WAYLAND,
    extra_args: Sequence[str] = (),
    host_ctx: HostRuntimeContext | None = None,
    executor: CommandExecutor | None = None,
    steam_root: Path | None = None,
) -> int:
    """Run a Windows executable (or Wine cmd.exe smoke test) inside a temporary sandbox."""
    if not cmd_smoke and exe_path is None:
        raise ValueError("Provide an executable path or pass --cmd-smoke.")

    resolved_steam = steam_root or find_steam_root()
    if resolved_steam is None:
        raise RuntimeError("Native Steam installation not found. Run 'proton-cage doctor'.")

    steam_env = discover_steam_environment(resolved_steam)
    proton_build = select_proton(steam_env.proton_builds, preferred=proton_name)

    app_dir: Path | None = None
    target_in_sandbox: str
    target_args: tuple[str, ...]
    effective_display = display_mode

    if cmd_smoke:
        target_in_sandbox = "cmd.exe"
        target_args = ("/c", "echo PROTON_CAGE_SMOKE_OK > C:\\smoke.txt")
        effective_display = DisplayMode.NONE
    else:
        assert exe_path is not None
        resolved_exe = exe_path.expanduser().resolve()
        if not resolved_exe.is_file():
            raise FileNotFoundError(f"Executable not found: {resolved_exe}")
        app_dir = resolved_exe.parent
        target_in_sandbox = f"/cage/app/{resolved_exe.name}"
        target_args = tuple(extra_args)

    ctx = host_ctx or HostRuntimeContext.from_host()
    runner = executor or SubprocessExecutor()

    print(
        f"Launching via {proton_build.display_name} "
        f"(network={'on' if allow_network else 'off'}, display={effective_display.value})"
    )

    with tempfile.TemporaryDirectory(prefix="proton-cage-testrun-") as tmp:
        root = Path(tmp)
        cage_home = root / "home"
        prefix_dir = root / "prefix"
        steam_stub = root / "steam-stub"
        cage_home.mkdir()
        prefix_dir.mkdir()
        steam_stub.mkdir()

        # Restrict permissions so temporary Wine prefixes are only readable by current user.
        os.chmod(root, 0o700)

        spec = build_proton_sandbox_spec(
            proton_build=proton_build,
            cage_home=cage_home,
            prefix_dir=prefix_dir,
            steam_stub_dir=steam_stub,
            target_in_sandbox=target_in_sandbox,
            target_args=target_args,
            app_dir=app_dir,
            app_read_only=True,
            allow_network=allow_network,
            display_mode=effective_display,
        )
        argv = build_bwrap_argv(spec, ctx)
        rc = runner.run_interactive(argv)
        if cmd_smoke and rc == 0:
            smoke_file = prefix_dir / "pfx" / "drive_c" / "smoke.txt"
            if smoke_file.is_file() and "PROTON_CAGE_SMOKE_OK" in smoke_file.read_text(
                encoding="utf-8", errors="replace"
            ):
                print("Smoke test verified: Windows cmd.exe wrote C:\\smoke.txt inside sandbox.")
            else:
                print("Smoke test warning: cmd.exe exited 0 but C:\\smoke.txt was not found.")
                return 1
        return rc
