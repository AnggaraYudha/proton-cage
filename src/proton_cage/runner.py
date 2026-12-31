"""Orchestration layer for running sandbox probes and direct Steam Proton executions."""

from __future__ import annotations

import json
import os
import select
import shutil
import subprocess
import tempfile
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Protocol

from proton_cage.config import GlobalConfig
from proton_cage.proton import (
    ProtonBuild,
    discover_steam_environment,
    find_steam_root,
    proton_supports_wayland,
    select_proton,
)
from proton_cage.registry import CageRecord, validate_cage_relative_path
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


# Loads Valve's proton script as a module inside the sandbox so we execute its full
# `init_session(True)` (DXVK, VKD3D-Proton, DLL overrides, shader cache) while invoking
# `wine` directly instead of `steam.exe` (`lsteamclient`, which aborts without Steam).
# Falls back to `proton runinprefix` + explicit DXVK/VKD3D overrides if internals change.
_PROTON_LAUNCHER_SCRIPT = r"""
import importlib.machinery, importlib.util, os, subprocess, sys

proton_script = "/cage/proton/proton"
target = sys.argv[1]
args = sys.argv[2:]

os.makedirs("/cage/prefix/shadercache/mesa", exist_ok=True)

sys.path.insert(0, "/cage/proton")
sys.argv = [proton_script, "run", target, *args]
loader = importlib.machinery.SourceFileLoader("valve_proton", proton_script)
spec = importlib.util.spec_from_loader("valve_proton", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)

if all(hasattr(mod, attr) for attr in ("Proton", "CompatData", "Session")):
    g_proton = mod.Proton("/cage/proton")
    mod.g_proton = g_proton
    g_proton.cleanup_legacy_dist()
    g_proton.do_steampipe_fixups()

    g_compatdata = mod.CompatData(os.environ["STEAM_COMPAT_DATA_PATH"])
    mod.g_compatdata = g_compatdata

    g_session = mod.Session()
    mod.g_session = g_session
    g_session.init_wine()
    if g_proton.missing_default_prefix():
        g_proton.make_default_prefix()

    g_session.init_session(True)
    rc = g_session.run_proc([g_proton.wine_bin, target, *args])
    g_session.run_proc([g_proton.wineserver_bin, "-w"])
    sys.exit(rc)

fallback_env = dict(os.environ)
fallback_env.setdefault(
    "WINEDLLOVERRIDES",
    "d3d9=n;d3d10core=n;d3d11=n;dxgi=n;d3d12=n;d3d12core=n",
)
rc = subprocess.call(
    ["/usr/bin/python3", proton_script, "runinprefix", target, *args],
    env=fallback_env,
)
wineserver_env = dict(fallback_env, WINEPREFIX="/cage/prefix/pfx")
for candidate in (
    "/cage/proton/files/bin/wineserver",
    "/cage/proton/dist/bin/wineserver",
):
    if os.path.isfile(candidate):
        subprocess.call([candidate, "-w"], env=wineserver_env)
        break
sys.exit(rc)
"""

# If a native Wayland launch fails within this startup window, retry cleanly in fallback display.
_WAYLAND_QUICK_FAIL_SECONDS = 5.0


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
    def run_interactive(self, argv: Sequence[str], *, stdin_text: str | None = None) -> int: ...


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

    def run_interactive(self, argv: Sequence[str], *, stdin_text: str | None = None) -> int:
        if stdin_text is not None:
            proc = subprocess.run(list(argv), input=stdin_text, text=True, check=False)
        else:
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
    extra_ro_binds: Sequence[BindMount] = (),
    chdir_override: str | None = None,
    allow_network: bool = False,
    display_mode: DisplayMode = DisplayMode.WAYLAND,
    private_x11_display: str | None = None,
    debug_log: bool = False,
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

    chdir = chdir_override or "/cage/prefix"
    if app_dir is not None:
        mount = BindMount(source=app_dir, dest="/cage/app", read_only=app_read_only)
        if app_read_only:
            ro_binds.append(mount)
        else:
            rw_binds.append(mount)
        if chdir_override is None:
            chdir = "/cage/app"
    ro_binds.extend(extra_ro_binds)

    # Point Steam compatibility and shader cache env vars inside the isolated cage so
    # Proton never touches ~/.local/share/Steam or leaks shader caches into host ~/.cache.
    env: dict[str, str] = {
        "STEAM_COMPAT_DATA_PATH": "/cage/prefix",
        "STEAM_COMPAT_CLIENT_INSTALL_PATH": "/cage/steam-stub",
        "STEAM_COMPAT_SHADER_PATH": "/cage/prefix/shadercache",
        "DXVK_STATE_CACHE_PATH": "/cage/prefix/shadercache",
        "VKD3D_SHADER_CACHE_PATH": "/cage/prefix/shadercache",
        "MESA_SHADER_CACHE_DIR": "/cage/prefix/shadercache/mesa",
        "SteamAppId": "0",
        "SteamGameId": "0",
        "PROTON_NO_ESYNC": "0",
        "PROTON_NO_FSYNC": "0",
    }
    if debug_log:
        env["PROTON_LOG"] = "1"
        env["PROTON_LOG_DIR"] = "/cage/prefix"
        env["WINEDEBUG"] = "err+all"

    command: tuple[str, ...] = (
        "/usr/bin/python3",
        "-c",
        _PROTON_LAUNCHER_SCRIPT,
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
        private_x11_display=private_x11_display,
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


def run_cage(
    cage: CageRecord,
    *,
    global_config: GlobalConfig | None = None,
    network_override: bool | None = None,
    proton_override: str | None = None,
    display_override: DisplayMode | None = None,
    debug_log: bool = False,
    extra_args: Sequence[str] = (),
    host_ctx: HostRuntimeContext | None = None,
    executor: CommandExecutor | None = None,
    steam_root: Path | None = None,
) -> int:
    """Launch a persistent cage's configured `main_exe` inside its isolated Proton sandbox."""
    if not cage.config.main_exe:
        raise ValueError(
            f"Cage '{cage.config.alias}' has no main_exe configured. "
            f"Set one with: proton-cage config {cage.config.alias} --main-exe app/<game>.exe"
        )
    return exec_in_cage(
        cage,
        cage.config.main_exe,
        global_config=global_config,
        network_override=network_override,
        proton_override=proton_override,
        display_override=display_override,
        debug_log=debug_log,
        extra_args=extra_args,
        host_ctx=host_ctx,
        executor=executor,
        steam_root=steam_root,
    )


def exec_in_cage(
    cage: CageRecord,
    target_exe: str,
    *,
    mount_ro_dir: Path | None = None,
    global_config: GlobalConfig | None = None,
    network_override: bool | None = None,
    proton_override: str | None = None,
    display_override: DisplayMode | None = None,
    debug_log: bool = False,
    extra_args: Sequence[str] = (),
    host_ctx: HostRuntimeContext | None = None,
    executor: CommandExecutor | None = None,
    steam_root: Path | None = None,
) -> int:
    """Execute any `.exe` (installer, redistributable, patcher, tool) inside an existing cage.

    Accepts either a cage-relative path (`app/...` or `prefix/...`) or a host filesystem `.exe`
    path (whose parent directory or explicit `--mount-ro` directory is mounted read-only at
    `/cage/installer` so large installer folders are never duplicated).
    """
    extra_ro_binds: list[BindMount] = []
    target_in_sandbox: str

    normalized_rel = target_exe.strip().replace("\\", "/")
    is_cage_rel = normalized_rel.startswith(("app/", "prefix/"))

    if is_cage_rel:
        rel_exe = validate_cage_relative_path(normalized_rel)
        host_exe = cage.root_dir / rel_exe
        if not host_exe.is_file():
            raise FileNotFoundError(
                f"Executable not found inside cage '{cage.config.alias}': {rel_exe}"
            )
        target_in_sandbox = f"/cage/{rel_exe}"
        if mount_ro_dir is not None:
            resolved_mount = mount_ro_dir.expanduser().resolve()
            if not resolved_mount.is_dir():
                raise FileNotFoundError(f"Read-only mount directory not found: {resolved_mount}")
            extra_ro_binds.append(
                BindMount(source=resolved_mount, dest="/cage/installer", read_only=True)
            )
    else:
        resolved_exe = Path(target_exe).expanduser().resolve()
        if not resolved_exe.is_file():
            raise FileNotFoundError(f"Executable not found: {resolved_exe}")

        if mount_ro_dir is not None:
            resolved_mount = mount_ro_dir.expanduser().resolve()
            if not resolved_mount.is_dir():
                raise FileNotFoundError(f"Read-only mount directory not found: {resolved_mount}")
            if not resolved_exe.is_relative_to(resolved_mount):
                raise ValueError(
                    f"Target executable {resolved_exe} is not inside --mount-ro {resolved_mount}."
                )
            rel_inside_mount = resolved_exe.relative_to(resolved_mount).as_posix()
            extra_ro_binds.append(
                BindMount(source=resolved_mount, dest="/cage/installer", read_only=True)
            )
            target_in_sandbox = f"/cage/installer/{rel_inside_mount}"
        else:
            extra_ro_binds.append(
                BindMount(source=resolved_exe.parent, dest="/cage/installer", read_only=True)
            )
            target_in_sandbox = f"/cage/installer/{resolved_exe.name}"

    gcfg = global_config or GlobalConfig()
    steam_override = Path(gcfg.steam_root) if gcfg.steam_root else None
    resolved_steam = steam_root or find_steam_root(override=steam_override)
    if resolved_steam is None:
        raise RuntimeError("Native Steam installation not found. Run 'proton-cage doctor'.")

    steam_env = discover_steam_environment(resolved_steam)
    preferred_proton = proton_override or cage.config.proton or gcfg.default_proton
    proton_build = select_proton(steam_env.proton_builds, preferred=preferred_proton)

    allow_network = cage.config.network if network_override is None else network_override
    requested_display = cage.config.display if display_override is None else display_override
    effective_display = _resolve_display_mode(requested_display, proton_build)

    target_chdir = str(PurePosixPath(target_in_sandbox).parent)
    ctx = host_ctx or HostRuntimeContext.from_host()
    runner = executor or SubprocessExecutor()

    rc, elapsed = _launch_cage_once(
        cage=cage,
        proton_build=proton_build,
        target_in_sandbox=target_in_sandbox,
        target_chdir=target_chdir,
        target_args=tuple(extra_args),
        extra_ro_binds=tuple(extra_ro_binds),
        allow_network=allow_network,
        display_mode=effective_display,
        debug_log=debug_log,
        host_ctx=ctx,
        runner=runner,
    )

    if (
        effective_display == DisplayMode.WAYLAND
        and rc != 0
        and elapsed < _WAYLAND_QUICK_FAIL_SECONDS
    ):
        print(f"Native Wayland exited early (code {rc}); falling back to compat display...")
        rc, _ = _launch_cage_once(
            cage=cage,
            proton_build=proton_build,
            target_in_sandbox=target_in_sandbox,
            target_chdir=target_chdir,
            target_args=tuple(extra_args),
            extra_ro_binds=tuple(extra_ro_binds),
            allow_network=allow_network,
            display_mode=DisplayMode.COMPAT,
            debug_log=debug_log,
            host_ctx=ctx,
            runner=runner,
        )

    if debug_log:
        for log_candidate in (cage.prefix_dir / "steam-0.log", cage.home_dir / "steam-0.log"):
            if log_candidate.is_file():
                print(f"Proton debug log written to: {log_candidate}")
                break
    return rc


def _resolve_display_mode(requested: DisplayMode, proton_build: ProtonBuild) -> DisplayMode:
    """Fall back cleanly when the chosen Proton build lacks native Wayland support."""
    if requested == DisplayMode.WAYLAND and not proton_supports_wayland(proton_build):
        if shutil.which("gamescope"):
            print(
                f"Note: {proton_build.display_name} lacks native Wayland support; "
                "using isolated gamescope display."
            )
            return DisplayMode.XWAYLAND_ISOLATED
        print(
            f"Note: {proton_build.display_name} does not advertise native Wayland support; "
            "using compat display."
        )
        return DisplayMode.COMPAT
    return requested


@contextmanager
def isolated_xwayland_display(
    *,
    geometry: str = "1280x720",
    xwayland_bin: str | None = None,
) -> Iterator[str]:
    """Start a private standalone Xwayland window and terminate it cleanly on exit."""
    binary = xwayland_bin or shutil.which("Xwayland")
    if not binary:
        raise RuntimeError(
            "Xwayland binary not found for xwayland-isolated mode. "
            "Install xwayland or gamescope, or use --display compat."
        )

    read_fd, write_fd = os.pipe()
    os.set_inheritable(write_fd, True)
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            [
                binary,
                "-displayfd",
                str(write_fd),
                "-nolisten",
                "tcp",
                "-noreset",
                "-geometry",
                geometry,
            ],
            pass_fds=(write_fd,),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        os.close(write_fd)
        write_fd = -1

        ready, _, _ = select.select([read_fd], [], [], 10.0)
        if not ready:
            raise RuntimeError("Timed out waiting for private Xwayland display to start.")
        raw = os.read(read_fd, 64).decode("utf-8", errors="replace").strip()
        if not raw.isdigit():
            stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(f"Private Xwayland failed to initialize: {stderr.strip()}")
        yield f":{raw}"
    finally:
        if write_fd != -1:
            os.close(write_fd)
        os.close(read_fd)
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)


def _launch_cage_once(
    *,
    cage: CageRecord,
    proton_build: ProtonBuild,
    target_in_sandbox: str,
    target_chdir: str,
    target_args: Sequence[str],
    extra_ro_binds: Sequence[BindMount] = (),
    allow_network: bool,
    display_mode: DisplayMode,
    debug_log: bool,
    host_ctx: HostRuntimeContext,
    runner: CommandExecutor,
) -> tuple[int, float]:
    print(
        f"Launching '{cage.config.alias}' ({cage.config.id}) via {proton_build.display_name} "
        f"(network={'on' if allow_network else 'off'}, display={display_mode.value})"
    )

    if display_mode == DisplayMode.XWAYLAND_ISOLATED:
        gamescope_bin = shutil.which("gamescope")
        if gamescope_bin and isinstance(runner, SubprocessExecutor):
            # gamescope creates an isolated micro-compositor window and passes its private
            # display socket cleanly to the wrapped bwrap command.
            spec = build_proton_sandbox_spec(
                proton_build=proton_build,
                cage_home=cage.home_dir,
                prefix_dir=cage.prefix_dir,
                steam_stub_dir=cage.steam_stub_dir,
                target_in_sandbox=target_in_sandbox,
                target_args=tuple(target_args),
                app_dir=cage.app_dir,
                app_read_only=False,
                extra_ro_binds=extra_ro_binds,
                chdir_override=target_chdir,
                allow_network=allow_network,
                display_mode=DisplayMode.COMPAT,
                debug_log=debug_log,
            )
            argv = [gamescope_bin, "--", *build_bwrap_argv(spec, host_ctx)]
            started = time.monotonic()
            rc = runner.run_interactive(argv)
            return rc, time.monotonic() - started

        with isolated_xwayland_display() as private_display:
            spec = build_proton_sandbox_spec(
                proton_build=proton_build,
                cage_home=cage.home_dir,
                prefix_dir=cage.prefix_dir,
                steam_stub_dir=cage.steam_stub_dir,
                target_in_sandbox=target_in_sandbox,
                target_args=tuple(target_args),
                app_dir=cage.app_dir,
                app_read_only=False,
                extra_ro_binds=extra_ro_binds,
                chdir_override=target_chdir,
                allow_network=allow_network,
                display_mode=DisplayMode.XWAYLAND_ISOLATED,
                private_x11_display=private_display,
                debug_log=debug_log,
            )
            argv = build_bwrap_argv(spec, host_ctx)
            started = time.monotonic()
            rc = runner.run_interactive(argv)
            return rc, time.monotonic() - started

    spec = build_proton_sandbox_spec(
        proton_build=proton_build,
        cage_home=cage.home_dir,
        prefix_dir=cage.prefix_dir,
        steam_stub_dir=cage.steam_stub_dir,
        target_in_sandbox=target_in_sandbox,
        target_args=tuple(target_args),
        app_dir=cage.app_dir,
        app_read_only=False,
        extra_ro_binds=extra_ro_binds,
        chdir_override=target_chdir,
        allow_network=allow_network,
        display_mode=display_mode,
        debug_log=debug_log,
    )
    argv = build_bwrap_argv(spec, host_ctx)
    started = time.monotonic()
    rc = runner.run_interactive(argv)
    elapsed = time.monotonic() - started
    return rc, elapsed
