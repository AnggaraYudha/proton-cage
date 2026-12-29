"""Steam library (`libraryfolders.vdf`), Proton, and Steam Linux Runtime discovery."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

_DEFAULT_STEAM_CANDIDATES = (
    Path(".local/share/Steam"),
    Path(".steam/steam"),
    Path(".steam/debian-installation"),
)

# Matches modern Steam VDF entries like: "path"		"/mnt/games/SteamLibrary"
_VDF_PATH_RE = re.compile(r'^\s*"path"\s+"([^"]+)"\s*$')


@dataclass(frozen=True)
class ProtonBuild:
    name: str
    path: Path
    is_custom: bool = False

    @property
    def proton_script(self) -> Path:
        return self.path / "proton"

    @property
    def display_name(self) -> str:
        return f"{self.name} (custom)" if self.is_custom else self.name


def proton_supports_wayland(build: ProtonBuild) -> bool:
    """Return True if the Proton build's launcher script handles PROTON_ENABLE_WAYLAND."""
    try:
        content = build.proton_script.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    return "PROTON_ENABLE_WAYLAND" in content


@dataclass(frozen=True)
class SteamEnvironment:
    steam_root: Path
    library_paths: tuple[Path, ...]
    proton_builds: tuple[ProtonBuild, ...]
    sniper_runtime: Path | None


def parse_library_folders_vdf(vdf_text: str) -> list[Path]:
    """Extract library folder paths from Steam's `libraryfolders.vdf`."""
    paths: list[Path] = []
    seen: set[str] = set()
    for line in vdf_text.splitlines():
        match = _VDF_PATH_RE.match(line)
        if not match:
            continue
        raw = match.group(1).replace("\\\\", "\\")
        if raw and raw not in seen:
            seen.add(raw)
            paths.append(Path(raw))
    return paths


def find_steam_root(
    *,
    home: Path | None = None,
    override: Path | None = None,
) -> Path | None:
    """Locate the native Steam installation directory."""
    if override is not None:
        resolved = override.expanduser().resolve()
        return resolved if (resolved / "steamapps").is_dir() else None

    base = (home or Path.home()).expanduser()
    for rel in _DEFAULT_STEAM_CANDIDATES:
        candidate = (base / rel).resolve()
        if (candidate / "steamapps").is_dir():
            return candidate
    return None


def discover_steam_environment(steam_root: Path) -> SteamEnvironment:
    """Discover Steam libraries, Proton builds, and Sniper runtime under `steam_root`."""
    root = steam_root.resolve()
    libraries = _collect_libraries(root)
    builds = _collect_proton_builds(root, libraries)
    sniper = _find_sniper_runtime(libraries)
    return SteamEnvironment(
        steam_root=root,
        library_paths=tuple(libraries),
        proton_builds=tuple(builds),
        sniper_runtime=sniper,
    )


def select_proton(
    builds: Sequence[ProtonBuild],
    preferred: str | None = None,
) -> ProtonBuild:
    """Pick a Proton build by explicit name or deterministic default preference."""
    if not builds:
        raise ValueError("No Steam Proton builds are installed.")

    if preferred:
        for build in builds:
            if build.name == preferred or build.display_name == preferred:
                return build
        lowered = preferred.lower()
        for build in builds:
            if build.name.lower() == lowered or build.display_name.lower() == lowered:
                return build
        available = ", ".join(b.name for b in builds)
        raise ValueError(f"Proton build '{preferred}' not found. Available: {available}")

    for build in builds:
        if build.name == "Proton - Experimental":
            return build

    # Fall back to the highest sorted build name (e.g. Proton 10.0 over Proton 9.0).
    return sorted(builds, key=lambda b: b.name, reverse=True)[0]


def _collect_libraries(steam_root: Path) -> list[Path]:
    libraries: list[Path] = [steam_root]
    seen: set[Path] = {steam_root}

    vdf_path = steam_root / "steamapps" / "libraryfolders.vdf"
    if vdf_path.is_file():
        try:
            vdf_text = vdf_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            vdf_text = ""
        for candidate in parse_library_folders_vdf(vdf_text):
            resolved = candidate.expanduser().resolve()
            if resolved not in seen and (resolved / "steamapps").is_dir():
                seen.add(resolved)
                libraries.append(resolved)
    return libraries


def _collect_proton_builds(steam_root: Path, libraries: Sequence[Path]) -> list[ProtonBuild]:
    builds: list[ProtonBuild] = []
    seen_paths: set[Path] = set()

    for lib in libraries:
        common_dir = lib / "steamapps" / "common"
        if not common_dir.is_dir():
            continue
        for entry in sorted(common_dir.iterdir()):
            resolved = entry.resolve()
            if resolved in seen_paths or not entry.is_dir():
                continue
            if (entry / "proton").is_file():
                seen_paths.add(resolved)
                builds.append(ProtonBuild(name=entry.name, path=resolved, is_custom=False))

    compat_dir = steam_root / "compatibilitytools.d"
    if compat_dir.is_dir():
        for entry in sorted(compat_dir.iterdir()):
            resolved = entry.resolve()
            if resolved in seen_paths or not entry.is_dir():
                continue
            if (entry / "proton").is_file():
                seen_paths.add(resolved)
                builds.append(ProtonBuild(name=entry.name, path=resolved, is_custom=True))

    return builds


def _find_sniper_runtime(libraries: Sequence[Path]) -> Path | None:
    for lib in libraries:
        sniper = lib / "steamapps" / "common" / "SteamLinuxRuntime_sniper"
        if (sniper / "_v2-entry-point").is_file() or (sniper / "files").is_dir():
            return sniper.resolve()
    return None
