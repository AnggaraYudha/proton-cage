"""Sandboxed single & multi-part archive inspection/extraction and prefix `.exe` diffing.

Supports single and multi-volume distributions:
- Numeric splits: `.zip.001`..`.00N`, `.7z.001`..`.00N`, `.rar.001`..`.00N`, `.iso.001`..`.00N`
- Multi-volume ZIP: `.z01`..`.zNN` + `.zip`
- Modern multi-volume RAR: `.part1.rar`..`.partN.rar` / `.part01.rar`..
- Legacy multi-volume RAR: `.rar` + `.r00`..`.rNN` (and `.s00`..)
- Single `.zip`, `.7z`, `.rar`, and `.iso` images
"""

from __future__ import annotations

import re
import shutil
import stat
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from proton_cage.registry import CageRecord, format_bytes
from proton_cage.runner import CommandExecutor, SubprocessExecutor
from proton_cage.sandbox import (
    BindMount,
    DisplayMode,
    HostRuntimeContext,
    SandboxSpec,
    build_bwrap_argv,
)

SUPPORTED_ARCHIVE_SUFFIXES = frozenset({".zip", ".7z", ".rar", ".iso"})

_PART_RAR_RE = re.compile(r"^(?P<base>.+?)\.part(?P<num>\d+)\.rar$", re.IGNORECASE)
_NUMERIC_SPLIT_RE = re.compile(r"^(?P<stem>.+)\.(?P<num>\d{3})$")
_ZIP_SPLIT_PART_RE = re.compile(r"^(?P<base>.+?)\.z(?P<num>\d{2,})$", re.IGNORECASE)
_LEGACY_RAR_PART_RE = re.compile(r"^(?P<base>.+?)\.(?P<letter>[rs])(?P<num>\d{2})$", re.IGNORECASE)

# Windows system directories under drive_c excluded when diffing newly installed apps.
_IGNORED_PREFIX_SUBPATHS = (
    "windows/system32",
    "windows/syswow64",
    "windows/winsxs",
    "windows/microsoft.net",
    "windows/installer",
    "windows/temp",
    "programdata/package cache",
)

_SECONDARY_EXE_KEYWORDS = ("unins", "crashhandler", "crashreport", "redist", "vcredist", "dxsetup")
_INSTALLER_EXE_KEYWORDS = ("setup", "install")
_DEFAULT_LARGE_BIN_BYTES = 200 * 1024 * 1024

# Executed inside a network-less `bwrap` sandbox for single `.zip` extraction (defense-in-depth).
_SAFE_ZIP_EXTRACT_SCRIPT = r"""
import shutil, stat, sys, zipfile
from pathlib import Path

archive_path = Path(sys.argv[1])
out_dir = Path(sys.argv[2]).resolve()
out_dir.mkdir(parents=True, exist_ok=True)
pwd_bytes = None
if len(sys.argv) > 3 and sys.argv[3] == "--stdin-password":
    raw = sys.stdin.readline().rstrip("\r\n")
    pwd_bytes = raw.encode("utf-8") if raw else None

with zipfile.ZipFile(archive_path, "r") as zf:
    for info in zf.infolist():
        if stat.S_ISLNK(info.external_attr >> 16):
            raise SystemExit(f"Blocked symlink entry in archive: {info.filename}")
        normalized = info.filename.replace("\\", "/")
        if normalized.startswith("/") or ".." in normalized.split("/"):
            raise SystemExit(f"Blocked unsafe archive path: {info.filename}")
        dest = (out_dir / normalized).resolve()
        if dest != out_dir and out_dir not in dest.parents:
            raise SystemExit(f"Blocked path escape: {info.filename}")
        if info.is_dir():
            dest.mkdir(parents=True, exist_ok=True)
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info, "r", pwd=pwd_bytes) as src, open(dest, "wb") as dst:
            shutil.copyfileobj(src, dst)
"""


class ImportErrorBase(ValueError):
    """Base error for archive inspection and extraction failures."""


class ImportSecurityError(ImportErrorBase):
    """Raised when an archive contains Zip-Slip path traversal or symlink entries."""


class ArchivePasswordRequired(ImportErrorBase):
    """Raised when an archive requires a password (or the provided password was wrong)."""


@dataclass(frozen=True)
class ArchiveVolumeSet:
    entry_file: Path
    volumes: tuple[Path, ...]
    archive_format: str
    base_name: str

    @property
    def volume_count(self) -> int:
        return len(self.volumes)

    @property
    def total_archive_bytes(self) -> int:
        total = 0
        for vol in self.volumes:
            try:
                total += vol.stat().st_size
            except OSError:
                continue
        return total


@dataclass(frozen=True)
class ArchiveEntry:
    path: str
    size: int
    is_dir: bool
    is_symlink: bool = False
    encrypted: bool = False


@dataclass(frozen=True)
class ArchiveReport:
    archive_path: Path
    archive_format: str
    file_count: int
    total_bytes: int
    top_level_entries: tuple[str, ...]
    detected_exes: tuple[str, ...]
    suspicious_entries: tuple[str, ...]
    volume_count: int = 1
    archive_bytes: int = 0
    encrypted: bool = False
    volume_set: ArchiveVolumeSet | None = None

    @property
    def has_warnings(self) -> bool:
        return bool(self.suspicious_entries)


def detect_archive_format(path: Path) -> str:
    """Return the normalized format identifier for a single or multi-part archive file."""
    return resolve_archive_volumes(path).archive_format


def resolve_archive_volumes(path: Path) -> ArchiveVolumeSet:
    """Normalize any archive/part file into a validated, contiguous `ArchiveVolumeSet`."""
    resolved = path.expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Archive not found: {resolved}")

    name = resolved.name
    parent = resolved.parent

    # 1. Modern multi-volume RAR: App.part1.rar / App.part01.rar
    part_rar = _PART_RAR_RE.match(name)
    if part_rar:
        return _resolve_part_rar_volumes(parent, part_rar.group("base"))

    # 2. Numeric splits: App.zip.001, App.7z.001, App.rar.001, App.iso.001, or App.001
    num_split = _NUMERIC_SPLIT_RE.match(name)
    if num_split:
        return _resolve_numeric_split_volumes(parent, num_split.group("stem"))

    # 3. Multi-volume ZIP via .z01 / .z02 / ... / .zip
    zip_part = _ZIP_SPLIT_PART_RE.match(name)
    if zip_part:
        return _resolve_zip_multipart_volumes(parent, zip_part.group("base"))

    # 4. Legacy multi-volume RAR via .r00 / .r01 / ... / .s00
    legacy_rar = _LEGACY_RAR_PART_RE.match(name)
    if legacy_rar:
        return _resolve_legacy_rar_volumes(parent, legacy_rar.group("base"))

    suffix = resolved.suffix.lower()
    if suffix == ".zip":
        if _find_sibling_ci(parent, f"{resolved.stem}.z01") is not None:
            return _resolve_zip_multipart_volumes(parent, resolved.stem)
        return ArchiveVolumeSet(
            entry_file=resolved,
            volumes=(resolved,),
            archive_format="zip",
            base_name=resolved.stem,
        )

    if suffix == ".rar":
        if _find_sibling_ci(parent, f"{resolved.stem}.r00") is not None:
            return _resolve_legacy_rar_volumes(parent, resolved.stem)
        return ArchiveVolumeSet(
            entry_file=resolved,
            volumes=(resolved,),
            archive_format="rar",
            base_name=resolved.stem,
        )

    if suffix in (".7z", ".iso"):
        return ArchiveVolumeSet(
            entry_file=resolved,
            volumes=(resolved,),
            archive_format=suffix.lstrip("."),
            base_name=resolved.stem,
        )

    raise ImportErrorBase(
        f"Unsupported archive format {suffix!r}. Supported: .zip, .7z, .rar, .iso, "
        "multi-part volumes (.001, .z01+.zip, .part1.rar, .rar+.r00), or a directory."
    )


def discover_archive_in_dir(directory: Path) -> ArchiveVolumeSet | None:
    """Detect a single archive/multi-part volume set inside a download directory with no `.exe`s."""
    resolved = directory.expanduser().resolve()
    if not resolved.is_dir():
        return None

    # If the directory already contains executables, treat it as a portable app or installer dir.
    for item in resolved.rglob("*"):
        if item.is_file() and item.suffix.lower() == ".exe":
            return None

    discovered: dict[Path, ArchiveVolumeSet] = {}
    for entry in sorted(resolved.iterdir()):
        if not entry.is_file():
            continue
        try:
            vol_set = resolve_archive_volumes(entry)
        except ImportErrorBase:
            continue
        discovered[vol_set.entry_file] = vol_set

    if len(discovered) == 1:
        return next(iter(discovered.values()))
    return None


def detect_installer_payload_dir(
    directory: Path,
    *,
    min_bin_bytes: int = _DEFAULT_LARGE_BIN_BYTES,
) -> tuple[Path, int] | None:
    """Detect a directory holding `setup.exe`/`install.exe` + large `*.bin` payload volumes."""
    resolved = directory.expanduser().resolve()
    if not resolved.is_dir():
        return None

    installer_exe: Path | None = None
    for entry in sorted(resolved.iterdir()):
        if entry.is_file() and entry.suffix.lower() == ".exe":
            if looks_like_installer_exe(entry.name):
                installer_exe = entry
                break
    if installer_exe is None:
        return None

    bin_bytes = 0
    for item in resolved.rglob("*"):
        if item.is_file() and item.suffix.lower() == ".bin":
            try:
                bin_bytes += item.stat().st_size
            except OSError:
                continue

    if bin_bytes >= min_bin_bytes:
        return (installer_exe, bin_bytes)
    return None


def find_nested_archive(app_dir: Path) -> ArchiveVolumeSet | None:
    """After extraction, detect a single nested `.iso` or archive when no `.exe` was extracted."""
    return discover_archive_in_dir(app_dir)


def inspect_archive(
    archive_path: Path,
    *,
    sevenz_bin: str | None = None,
    password: str | None = None,
    volume_set: ArchiveVolumeSet | None = None,
) -> ArchiveReport:
    """Inspect a single or multi-part archive without extracting, flagging traversal/symlinks."""
    resolved_set = volume_set or resolve_archive_volumes(archive_path)

    if resolved_set.archive_format == "zip" and resolved_set.volume_count == 1:
        entries = _list_zip_entries(resolved_set.entry_file)
    else:
        tool = sevenz_bin or shutil.which("7z") or shutil.which("7zz")
        if not tool:
            raise RuntimeError(
                f"Inspecting/extracting {resolved_set.archive_format} archives requires 7zip. "
                "Install it with: sudo apt install 7zip"
            )
        entries = _list_7z_entries(resolved_set.entry_file, tool, password=password)

    return build_archive_report(
        resolved_set.entry_file,
        resolved_set.archive_format,
        entries,
        volume_set=resolved_set,
    )


def build_archive_report(
    archive_path: Path,
    archive_format: str,
    entries: list[ArchiveEntry],
    *,
    volume_set: ArchiveVolumeSet | None = None,
) -> ArchiveReport:
    """Pure analyzer turning raw archive entries into a transparent security report."""
    file_count = 0
    total_bytes = 0
    top_levels: list[str] = []
    seen_top: set[str] = set()
    exes: list[str] = []
    suspicious: list[str] = []
    encrypted = False

    for entry in entries:
        if entry.encrypted:
            encrypted = True
        reason = _suspicious_reason(entry.path, entry.is_symlink)
        if reason is not None:
            suspicious.append(f"{entry.path} ({reason})")

        normalized = entry.path.replace("\\", "/").lstrip("/")
        if normalized:
            first_part = normalized.split("/", 1)[0]
            if first_part and first_part not in seen_top:
                seen_top.add(first_part)
                top_levels.append(first_part)

        if not entry.is_dir:
            file_count += 1
            total_bytes += max(0, entry.size)
            if normalized.lower().endswith(".exe"):
                exes.append(normalized)

    vol_count = volume_set.volume_count if volume_set else 1
    archive_bytes = volume_set.total_archive_bytes if volume_set else _safe_file_size(archive_path)

    return ArchiveReport(
        archive_path=archive_path,
        archive_format=archive_format,
        file_count=file_count,
        total_bytes=total_bytes,
        top_level_entries=tuple(top_levels),
        detected_exes=tuple(sorted(exes, key=str.lower)),
        suspicious_entries=tuple(suspicious),
        volume_count=vol_count,
        archive_bytes=archive_bytes,
        encrypted=encrypted,
        volume_set=volume_set,
    )


def format_archive_report(report: ArchiveReport) -> str:
    """Format an `ArchiveReport` for transparent user inspection before extraction."""
    lines = [
        f"Archive preview: {report.archive_path.name} ({report.archive_format})",
    ]
    if report.volume_count > 1:
        size_str = format_bytes(report.archive_bytes)
        lines.append(f"  Volumes:           {report.volume_count} parts ({size_str})")
    elif report.archive_bytes > 0:
        lines.append(f"  Archive size:      {format_bytes(report.archive_bytes)}")

    lines.append(f"  Files:             {report.file_count}")
    lines.append(f"  Uncompressed size: {format_bytes(report.total_bytes)}")
    if report.encrypted:
        lines.append("  Encryption:        password-protected")

    if report.top_level_entries:
        preview_top = list(report.top_level_entries[:10])
        suffix = (
            f" (+{len(report.top_level_entries) - 10} more)"
            if len(report.top_level_entries) > 10
            else ""
        )
        lines.append(f"  Top-level items:   {', '.join(preview_top)}{suffix}")

    if report.detected_exes:
        lines.append("  Detected .exe files:")
        for exe in report.detected_exes[:12]:
            lines.append(f"    - {exe}")
        if len(report.detected_exes) > 12:
            lines.append(f"    ... (+{len(report.detected_exes) - 12} more)")
    else:
        lines.append("  Detected .exe files: none")

    if report.suspicious_entries:
        lines.append("  [SECURITY WARNING] Suspicious entries blocked:")
        for item in report.suspicious_entries[:10]:
            lines.append(f"    ! {item}")
        if len(report.suspicious_entries) > 10:
            lines.append(f"    ! ... (+{len(report.suspicious_entries) - 10} more)")

    return "\n".join(lines)


def extract_archive_sandboxed(
    archive_path: Path,
    dest_dir: Path,
    *,
    report: ArchiveReport | None = None,
    password: str | None = None,
    host_ctx: HostRuntimeContext | None = None,
    executor: CommandExecutor | None = None,
    sevenz_bin: str | None = None,
) -> ArchiveReport:
    """Extract a single or multi-part archive inside an offline `bwrap` sandbox.

    Least-privilege guarantee: mounts an empty `--tmpfs /cage/archive` and binds ONLY the
    matched volume files read-only so unrelated files in the download folder remain invisible.
    """
    checked_report = report or inspect_archive(
        archive_path, sevenz_bin=sevenz_bin, password=password
    )
    volume_set = checked_report.volume_set or resolve_archive_volumes(archive_path)

    if checked_report.suspicious_entries:
        sample = "; ".join(checked_report.suspicious_entries[:5])
        raise ImportSecurityError(
            f"Refusing to extract unsafe archive '{volume_set.entry_file.name}': {sample}"
        )

    dest_dir.mkdir(parents=True, exist_ok=True)
    ctx = host_ctx or HostRuntimeContext.from_host()
    runner = executor or SubprocessExecutor()

    sandbox_entry = f"/cage/archive/{volume_set.entry_file.name}"
    use_python_zip = (
        volume_set.archive_format == "zip"
        and volume_set.volume_count == 1
        and not checked_report.encrypted
    )

    stdin_text: str | None = None
    if use_python_zip:
        command: tuple[str, ...] = (
            "/usr/bin/python3",
            "-c",
            _SAFE_ZIP_EXTRACT_SCRIPT,
            sandbox_entry,
            "/cage/out",
        )
    else:
        tool = sevenz_bin or shutil.which("7z") or shutil.which("7zz")
        if tool:
            command = (tool, "x", "-y", "-o/cage/out", sandbox_entry)
            if password is not None:
                stdin_text = f"{password}\n"
        elif volume_set.archive_format == "zip" and volume_set.volume_count == 1:
            # Fallback to Python stdlib zipfile for encrypted single ZIP when 7z is absent.
            command = (
                "/usr/bin/python3",
                "-c",
                _SAFE_ZIP_EXTRACT_SCRIPT,
                sandbox_entry,
                "/cage/out",
                "--stdin-password",
            )
            stdin_text = f"{password or ''}\n"
        else:
            raise RuntimeError(
                f"Extracting {volume_set.archive_format} requires 7zip: sudo apt install 7zip"
            )

    ro_volume_binds = tuple(
        BindMount(source=vol, dest=f"/cage/archive/{vol.name}", read_only=True)
        for vol in volume_set.volumes
    )

    with tempfile.TemporaryDirectory(prefix="proton-cage-extract-") as tmp:
        cage_home = Path(tmp) / "home"
        cage_home.mkdir()
        spec = SandboxSpec(
            cage_home=cage_home,
            command=command,
            tmpfs_dirs=("/cage/archive",),
            ro_binds=ro_volume_binds,
            rw_binds=(BindMount(source=dest_dir.resolve(), dest="/cage/out", read_only=False),),
            allow_network=False,
            display_mode=DisplayMode.NONE,
            enable_gpu=False,
            enable_audio=False,
            chdir="/cage/out",
        )
        argv = build_bwrap_argv(spec, ctx)
        rc = runner.run_interactive(argv, stdin_text=stdin_text)

    if rc != 0:
        raise RuntimeError(f"Sandboxed archive extraction failed with exit code {rc}.")
    return checked_report


def snapshot_prefix_exes(cage: CageRecord) -> set[str]:
    """Snapshot non-system `.exe` files under `<cage>/prefix/pfx/drive_c`."""
    drive_c = cage.prefix_dir / "pfx" / "drive_c"
    if not drive_c.is_dir():
        return set()

    found: set[str] = set()
    for path in drive_c.rglob("*"):
        if not path.is_file() or path.suffix.lower() != ".exe":
            continue
        rel_drive = path.relative_to(drive_c).as_posix().lower()
        if any(rel_drive.startswith(prefix) for prefix in _IGNORED_PREFIX_SUBPATHS):
            continue
        found.add(path.relative_to(cage.root_dir).as_posix())
    return found


def diff_new_exes(before: set[str], after: set[str]) -> list[str]:
    """Return newly installed `.exe` paths sorted with likely main binaries first."""
    added = after - before

    def sort_key(rel: str) -> tuple[int, int, str]:
        name = PurePosixPath(rel).name.lower()
        is_secondary = 1 if any(kw in name for kw in _SECONDARY_EXE_KEYWORDS) else 0
        depth = len(PurePosixPath(rel).parts)
        return (is_secondary, depth, rel.lower())

    return sorted(added, key=sort_key)


def looks_like_installer_exe(rel_path: str) -> bool:
    """Return True if an `.exe` filename looks like a setup/installer package."""
    name = PurePosixPath(rel_path).name.lower()
    return any(kw in name for kw in _INSTALLER_EXE_KEYWORDS)


def _resolve_part_rar_volumes(parent: Path, base: str) -> ArchiveVolumeSet:
    base_lower = base.lower()
    matches: dict[int, Path] = {}
    width = 1
    for entry in parent.iterdir():
        if not entry.is_file():
            continue
        m = _PART_RAR_RE.match(entry.name)
        if m and m.group("base").lower() == base_lower:
            num_str = m.group("num")
            width = max(width, len(num_str))
            matches[int(num_str)] = entry.resolve()

    if not matches:
        raise ImportErrorBase(f"No .part*.rar volumes found for {base!r}.")
    max_num = max(matches)
    missing = [
        f"{base}.part{str(i).zfill(width)}.rar" for i in range(1, max_num + 1) if i not in matches
    ]
    if missing:
        raise ImportErrorBase(f"Missing multi-part RAR volume(s): {', '.join(missing[:5])}")

    ordered = tuple(matches[i] for i in range(1, max_num + 1))
    return ArchiveVolumeSet(
        entry_file=ordered[0],
        volumes=ordered,
        archive_format="rar-multipart",
        base_name=base,
    )


def _resolve_numeric_split_volumes(parent: Path, stem: str) -> ArchiveVolumeSet:
    stem_lower = stem.lower()
    matches: dict[int, Path] = {}
    for entry in parent.iterdir():
        if not entry.is_file():
            continue
        m = _NUMERIC_SPLIT_RE.match(entry.name)
        if m and m.group("stem").lower() == stem_lower:
            matches[int(m.group("num"))] = entry.resolve()

    if not matches:
        raise ImportErrorBase(f"No split volumes found for {stem!r}.")
    max_num = max(matches)
    missing = [f"{stem}.{i:03d}" for i in range(1, max_num + 1) if i not in matches]
    if missing:
        raise ImportErrorBase(f"Missing split archive volume(s): {', '.join(missing[:5])}")

    ordered = tuple(matches[i] for i in range(1, max_num + 1))
    stem_path = Path(stem)
    inner_suffix = stem_path.suffix.lower()
    if inner_suffix in SUPPORTED_ARCHIVE_SUFFIXES:
        fmt = f"{inner_suffix.lstrip('.')}-split"
        clean_base = stem_path.stem
    else:
        fmt = "split"
        clean_base = stem

    return ArchiveVolumeSet(
        entry_file=ordered[0],
        volumes=ordered,
        archive_format=fmt,
        base_name=clean_base,
    )


def _resolve_zip_multipart_volumes(parent: Path, base: str) -> ArchiveVolumeSet:
    base_lower = base.lower()
    zip_entry = _find_sibling_ci(parent, f"{base}.zip")
    if zip_entry is None:
        raise ImportErrorBase(
            f"Missing closing multi-volume ZIP entry file: {base}.zip "
            "(split .z01/.z02 archives require the final .zip file)."
        )

    parts: dict[int, Path] = {}
    for entry in parent.iterdir():
        if not entry.is_file():
            continue
        m = _ZIP_SPLIT_PART_RE.match(entry.name)
        if m and m.group("base").lower() == base_lower:
            parts[int(m.group("num"))] = entry.resolve()

    if not parts:
        raise ImportErrorBase(f"No .z01/.z02 split volumes found for {base!r}.")
    max_num = max(parts)
    missing = [f"{base}.z{i:02d}" for i in range(1, max_num + 1) if i not in parts]
    if missing:
        raise ImportErrorBase(f"Missing split ZIP volume(s): {', '.join(missing[:5])}")

    ordered = tuple(parts[i] for i in range(1, max_num + 1)) + (zip_entry,)
    return ArchiveVolumeSet(
        entry_file=zip_entry,
        volumes=ordered,
        archive_format="zip-multipart",
        base_name=base,
    )


def _resolve_legacy_rar_volumes(parent: Path, base: str) -> ArchiveVolumeSet:
    base_lower = base.lower()
    rar_entry = _find_sibling_ci(parent, f"{base}.rar")
    if rar_entry is None:
        raise ImportErrorBase(f"Missing entry volume for legacy split RAR: {base}.rar")

    r_parts: dict[int, Path] = {}
    s_parts: dict[int, Path] = {}
    for entry in parent.iterdir():
        if not entry.is_file():
            continue
        m = _LEGACY_RAR_PART_RE.match(entry.name)
        if m and m.group("base").lower() == base_lower:
            letter = m.group("letter").lower()
            idx = int(m.group("num"))
            if letter == "r":
                r_parts[idx] = entry.resolve()
            else:
                s_parts[idx] = entry.resolve()

    missing: list[str] = []
    if s_parts:
        for i in range(0, 100):
            if i not in r_parts:
                missing.append(f"{base}.r{i:02d}")
        for i in range(0, max(s_parts) + 1):
            if i not in s_parts:
                missing.append(f"{base}.s{i:02d}")
    elif r_parts:
        for i in range(0, max(r_parts) + 1):
            if i not in r_parts:
                missing.append(f"{base}.r{i:02d}")

    if missing:
        raise ImportErrorBase(f"Missing legacy RAR volume(s): {', '.join(missing[:5])}")

    ordered = (
        (rar_entry,)
        + tuple(r_parts[i] for i in sorted(r_parts))
        + tuple(s_parts[i] for i in sorted(s_parts))
    )
    return ArchiveVolumeSet(
        entry_file=rar_entry,
        volumes=ordered,
        archive_format="rar-multipart",
        base_name=base,
    )


def _find_sibling_ci(parent: Path, filename: str) -> Path | None:
    exact = parent / filename
    if exact.is_file():
        return exact.resolve()
    target = filename.lower()
    for entry in parent.iterdir():
        if entry.is_file() and entry.name.lower() == target:
            return entry.resolve()
    return None


def _safe_file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _list_zip_entries(archive_path: Path) -> list[ArchiveEntry]:
    entries: list[ArchiveEntry] = []
    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                is_symlink = stat.S_ISLNK(info.external_attr >> 16)
                is_encrypted = bool(info.flag_bits & 0x1)
                entries.append(
                    ArchiveEntry(
                        path=info.filename,
                        size=info.file_size,
                        is_dir=info.is_dir(),
                        is_symlink=is_symlink,
                        encrypted=is_encrypted,
                    )
                )
    except zipfile.BadZipFile as exc:
        raise ImportErrorBase(f"Invalid or corrupted ZIP archive: {archive_path.name}") from exc
    return entries


def _list_7z_entries(
    archive_path: Path, sevenz_bin: str, *, password: str | None = None
) -> list[ArchiveEntry]:
    stdin_payload = f"{password}\n" if password is not None else "\n"
    proc = subprocess.run(
        [sevenz_bin, "l", "-slt", str(archive_path)],
        input=stdin_payload,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        lowered = combined.lower()
        if any(
            marker in lowered
            for marker in ("wrong password", "enter password", "can not open encrypted archive")
        ):
            raise ArchivePasswordRequired(
                f"Archive '{archive_path.name}' requires a valid password to inspect."
            )
        raise ImportErrorBase(f"Failed to inspect archive with 7z: {combined}")
    return parse_7z_slt_output(proc.stdout)


def parse_7z_slt_output(output: str) -> list[ArchiveEntry]:
    """Parse `7z l -slt` structured output into `ArchiveEntry` records."""
    marker = "----------"
    idx = output.find(marker)
    body = output[idx + len(marker) :] if idx != -1 else output

    entries: list[ArchiveEntry] = []
    current: dict[str, str] = {}

    def flush() -> None:
        path = current.get("Path", "")
        if not path:
            return
        size_raw = current.get("Size", "0").strip()
        size = int(size_raw) if size_raw.isdigit() else 0
        is_dir = current.get("Folder", "-") == "+"
        attrs = current.get("Attributes", "")
        symlink_target = current.get("Symbolic Link", "").strip()
        is_symlink = bool(symlink_target) or attrs.startswith("l")
        is_encrypted = current.get("Encrypted", "-") == "+"
        entries.append(
            ArchiveEntry(
                path=path,
                size=size,
                is_dir=is_dir,
                is_symlink=is_symlink,
                encrypted=is_encrypted,
            )
        )

    for line in body.splitlines():
        stripped = line.strip()
        if not stripped:
            flush()
            current = {}
            continue
        if " = " in line:
            key, val = line.split(" = ", 1)
            current[key.strip()] = val.strip()
    flush()
    return entries


def _suspicious_reason(raw_path: str, is_symlink: bool) -> str | None:
    if is_symlink:
        return "symlink entry"
    if "\x00" in raw_path:
        return "null byte in path"
    normalized = raw_path.replace("\\", "/")
    if normalized.startswith("/"):
        return "absolute path"
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        return "drive-prefixed path"
    if ".." in PurePosixPath(normalized).parts:
        return "path traversal ('..')"
    return None
