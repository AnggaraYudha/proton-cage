"""Sandboxed archive inspection/extraction and prefix `.exe` diffing."""

from __future__ import annotations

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

SUPPORTED_ARCHIVE_SUFFIXES = frozenset({".zip", ".7z", ".rar"})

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

# Executed inside a network-less `bwrap` sandbox for `.zip` extraction (defense-in-depth).
_SAFE_ZIP_EXTRACT_SCRIPT = r"""
import os, shutil, stat, sys, zipfile
from pathlib import Path

archive_path = Path(sys.argv[1])
out_dir = Path(sys.argv[2]).resolve()
out_dir.mkdir(parents=True, exist_ok=True)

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
        with zf.open(info, "r") as src, open(dest, "wb") as dst:
            shutil.copyfileobj(src, dst)
"""


class ImportErrorBase(ValueError):
    """Base error for archive inspection and extraction failures."""


class ImportSecurityError(ImportErrorBase):
    """Raised when an archive contains Zip-Slip path traversal or symlink entries."""


@dataclass(frozen=True)
class ArchiveEntry:
    path: str
    size: int
    is_dir: bool
    is_symlink: bool = False


@dataclass(frozen=True)
class ArchiveReport:
    archive_path: Path
    archive_format: str
    file_count: int
    total_bytes: int
    top_level_entries: tuple[str, ...]
    detected_exes: tuple[str, ...]
    suspicious_entries: tuple[str, ...]

    @property
    def has_warnings(self) -> bool:
        return bool(self.suspicious_entries)


def detect_archive_format(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".zip":
        return "zip"
    if suffix == ".7z":
        return "7z"
    if suffix == ".rar":
        return "rar"
    raise ImportErrorBase(
        f"Unsupported archive format {suffix!r}. Supported: .zip, .7z, .rar (or a directory)."
    )


def inspect_archive(
    archive_path: Path,
    *,
    sevenz_bin: str | None = None,
) -> ArchiveReport:
    """Inspect an archive without extracting it, flagging traversal and symlink risks."""
    resolved = archive_path.expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Archive not found: {resolved}")

    fmt = detect_archive_format(resolved)
    if fmt == "zip":
        entries = _list_zip_entries(resolved)
    else:
        tool = sevenz_bin or shutil.which("7z") or shutil.which("7zz")
        if not tool:
            raise RuntimeError(
                f"Extracting .{fmt} archives requires 7zip. Install it with: sudo apt install 7zip"
            )
        entries = _list_7z_entries(resolved, tool)

    return build_archive_report(resolved, fmt, entries)


def build_archive_report(
    archive_path: Path,
    archive_format: str,
    entries: list[ArchiveEntry],
) -> ArchiveReport:
    """Pure analyzer turning raw archive entries into a transparent security report."""
    file_count = 0
    total_bytes = 0
    top_levels: list[str] = []
    seen_top: set[str] = set()
    exes: list[str] = []
    suspicious: list[str] = []

    for entry in entries:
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

    return ArchiveReport(
        archive_path=archive_path,
        archive_format=archive_format,
        file_count=file_count,
        total_bytes=total_bytes,
        top_level_entries=tuple(top_levels),
        detected_exes=tuple(sorted(exes, key=str.lower)),
        suspicious_entries=tuple(suspicious),
    )


def format_archive_report(report: ArchiveReport) -> str:
    """Format an `ArchiveReport` for transparent user inspection before extraction."""
    lines = [
        f"Archive preview: {report.archive_path.name} ({report.archive_format})",
        f"  Files:             {report.file_count}",
        f"  Uncompressed size: {format_bytes(report.total_bytes)}",
    ]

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
    host_ctx: HostRuntimeContext | None = None,
    executor: CommandExecutor | None = None,
    sevenz_bin: str | None = None,
) -> ArchiveReport:
    """Extract an archive inside a network-less `bwrap` sandbox with only `dest_dir` writable."""
    resolved = archive_path.expanduser().resolve()
    checked_report = report or inspect_archive(resolved, sevenz_bin=sevenz_bin)

    if checked_report.suspicious_entries:
        sample = "; ".join(checked_report.suspicious_entries[:5])
        raise ImportSecurityError(f"Refusing to extract unsafe archive '{resolved.name}': {sample}")

    dest_dir.mkdir(parents=True, exist_ok=True)
    ctx = host_ctx or HostRuntimeContext.from_host()
    runner = executor or SubprocessExecutor()

    sandbox_archive = f"/cage/archive/{resolved.name}"
    if checked_report.archive_format == "zip":
        command: tuple[str, ...] = (
            "/usr/bin/python3",
            "-c",
            _SAFE_ZIP_EXTRACT_SCRIPT,
            sandbox_archive,
            "/cage/out",
        )
    else:
        tool = sevenz_bin or shutil.which("7z") or shutil.which("7zz")
        if not tool:
            raise RuntimeError(
                f"Extracting .{checked_report.archive_format} requires 7zip: sudo apt install 7zip"
            )
        command = (tool, "x", "-y", "-o/cage/out", sandbox_archive)

    with tempfile.TemporaryDirectory(prefix="proton-cage-extract-") as tmp:
        cage_home = Path(tmp) / "home"
        cage_home.mkdir()
        spec = SandboxSpec(
            cage_home=cage_home,
            command=command,
            ro_binds=(BindMount(source=resolved, dest=sandbox_archive, read_only=True),),
            rw_binds=(BindMount(source=dest_dir.resolve(), dest="/cage/out", read_only=False),),
            allow_network=False,
            display_mode=DisplayMode.NONE,
            enable_gpu=False,
            enable_audio=False,
            chdir="/cage/out",
        )
        argv = build_bwrap_argv(spec, ctx)
        rc = runner.run_interactive(argv)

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


def _list_zip_entries(archive_path: Path) -> list[ArchiveEntry]:
    entries: list[ArchiveEntry] = []
    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                is_symlink = stat.S_ISLNK(info.external_attr >> 16)
                entries.append(
                    ArchiveEntry(
                        path=info.filename,
                        size=info.file_size,
                        is_dir=info.is_dir(),
                        is_symlink=is_symlink,
                    )
                )
    except zipfile.BadZipFile as exc:
        raise ImportErrorBase(f"Invalid or corrupted ZIP archive: {archive_path.name}") from exc
    return entries


def _list_7z_entries(archive_path: Path, sevenz_bin: str) -> list[ArchiveEntry]:
    proc = subprocess.run(
        [sevenz_bin, "l", "-slt", str(archive_path)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise ImportErrorBase(f"Failed to inspect archive with 7z: {detail}")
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
        entries.append(ArchiveEntry(path=path, size=size, is_dir=is_dir, is_symlink=is_symlink))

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
