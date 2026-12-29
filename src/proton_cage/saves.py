"""Save-file discovery, in-cage checkpoint snapshots, and auto-locking save subshell."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tomllib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from proton_cage.config import atomic_write_text, serialize_flat_toml
from proton_cage.registry import (
    CageRecord,
    discover_save_candidates,
    format_bytes,
    validate_cage_relative_path,
)

# Common folder names used by portable Windows apps that write saves inside `app/`.
_APP_SAVE_DIR_NAMES = frozenset({"save", "saves", "saved", "savegames", "savedata", "userdata"})
# Cache, log, and crash-dump subdirectories skipped during auto-checkpoints to avoid disk bloat.
_IGNORED_CHECKPOINT_SUBDIRS = frozenset(
    {
        "cache",
        "caches",
        "code cache",
        "crashdumps",
        "crashes",
        "gpucache",
        "logs",
        "shadercache",
        "temp",
        "tmp",
        "webcache",
    }
)
PRE_RESTORE_NAME = "pre-restore"
_MAX_RECENT_FILE_BYTES = 50 * 1024 * 1024
_SLUG_RE = re.compile(r"[^a-zA-Z0-9_-]+")


class SaveError(ValueError):
    """Raised when save paths or checkpoints cannot be resolved or restored."""


@dataclass(frozen=True)
class RecentSaveFile:
    rel_path: str
    size_bytes: int
    mtime: float


@dataclass(frozen=True)
class SaveReport:
    cage: CageRecord
    pinned_path: str | None
    prefix_candidates: tuple[str, ...]
    app_candidates: tuple[str, ...]
    recent_files: tuple[RecentSaveFile, ...]


@dataclass(frozen=True)
class CheckpointInfo:
    name: str
    label: str
    created_at: str
    source_paths: tuple[str, ...]
    file_count: int
    total_bytes: int
    path: Path


def inspect_saves(cage: CageRecord) -> SaveReport:
    """Discover probable save folders across both the Wine prefix and `app/`, plus recent files."""
    prefix_paths = [p.relative_to(cage.root_dir).as_posix() for p in discover_save_candidates(cage)]
    if cage.config.saves_path and cage.config.saves_path in prefix_paths:
        prefix_paths.remove(cage.config.saves_path)

    app_paths = _discover_app_save_dirs(cage)
    recent = _find_recent_candidate_files(cage, limit=10)
    return SaveReport(
        cage=cage,
        pinned_path=cage.config.saves_path,
        prefix_candidates=tuple(prefix_paths),
        app_candidates=tuple(app_paths),
        recent_files=tuple(recent),
    )


def format_save_report(report: SaveReport) -> str:
    """Render a human-readable save-file discovery summary."""
    cfg = report.cage.config
    lines = [f"Save locations for '{cfg.alias}' ({cfg.id}):"]
    lines.append(f"  Pinned saves_path: {report.pinned_path or '(auto)'}")

    if report.prefix_candidates:
        lines.append("  Detected in Wine prefix (AppData/Documents/Saved Games):")
        for rel in report.prefix_candidates:
            lines.append(f"    - {rel}")
    else:
        lines.append("  Detected in Wine prefix: none")

    if report.app_candidates:
        lines.append("  Detected in app/ directory:")
        for rel in report.app_candidates:
            lines.append(f"    - {rel}")

    if report.recent_files:
        lines.append("  Most recently modified candidate files:")
        for item in report.recent_files:
            ts = datetime.fromtimestamp(item.mtime, tz=UTC).strftime("%Y-%m-%d %H:%M")
            lines.append(f"    - {item.rel_path} ({format_bytes(item.size_bytes)}, {ts} UTC)")

    return "\n".join(lines)


def create_checkpoint(cage: CageRecord, label: str | None = None) -> CheckpointInfo:
    """Snapshot detected (or pinned) save paths into `<cage>/checkpoints/<stamp>_<slug>/`."""
    sources = _resolve_checkpoint_sources(cage)
    if not sources:
        raise SaveError(
            f"No save files detected for '{cage.config.alias}'. Play and save first, or pin a "
            f"path with: proton-cage saves {cage.config.alias} --pin <rel-path>"
        )

    now = datetime.now(UTC)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    clean_label = (label or "checkpoint").strip() or "checkpoint"
    slug = _SLUG_RE.sub("-", clean_label).strip("-").lower() or "checkpoint"
    cp_name = f"{stamp}_{slug}"
    cp_dir = cage.checkpoints_dir / cp_name
    return _write_checkpoint_dir(cage, cp_dir, cp_name, clean_label, sources, now)


def _write_checkpoint_dir(
    cage: CageRecord,
    cp_dir: Path,
    cp_name: str,
    clean_label: str,
    sources: list[Path],
    now: datetime,
) -> CheckpointInfo:
    cp_dir.mkdir(parents=True, exist_ok=False)
    os.chmod(cp_dir, 0o700)

    data_root = cp_dir / "files"
    file_count = 0
    total_bytes = 0
    rel_sources: list[str] = []

    for src in sources:
        rel = src.relative_to(cage.root_dir).as_posix()
        rel_sources.append(rel)
        dest = data_root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dest, dirs_exist_ok=True, ignore=_ignore_checkpoint_bloat)
            for copied in dest.rglob("*"):
                if copied.is_file():
                    file_count += 1
                    total_bytes += copied.stat().st_size
        else:
            shutil.copy2(src, dest)
            file_count += 1
            total_bytes += dest.stat().st_size

    meta = serialize_flat_toml(
        {
            "label": clean_label,
            "created_at": now.isoformat(timespec="seconds"),
            "sources_json": json.dumps(rel_sources),
            "file_count": file_count,
            "total_bytes": total_bytes,
        }
    )
    atomic_write_text(cp_dir / "checkpoint.toml", meta)

    return CheckpointInfo(
        name=cp_name,
        label=clean_label,
        created_at=now.isoformat(timespec="seconds"),
        source_paths=tuple(rel_sources),
        file_count=file_count,
        total_bytes=total_bytes,
        path=cp_dir,
    )


def list_checkpoints(cage: CageRecord) -> list[CheckpointInfo]:
    """List saved checkpoints for a cage, newest first."""
    if not cage.checkpoints_dir.is_dir():
        return []
    items: list[CheckpointInfo] = []
    for entry in cage.checkpoints_dir.iterdir():
        if entry.name.startswith("."):
            continue
        meta_path = entry / "checkpoint.toml"
        if not entry.is_dir() or not meta_path.is_file():
            continue
        raw = tomllib.loads(meta_path.read_text(encoding="utf-8"))
        sources = tuple(json.loads(str(raw.get("sources_json", "[]"))))
        items.append(
            CheckpointInfo(
                name=entry.name,
                label=str(raw.get("label", entry.name)),
                created_at=str(raw.get("created_at", "")),
                source_paths=sources,
                file_count=int(raw.get("file_count", 0)),
                total_bytes=int(raw.get("total_bytes", 0)),
                path=entry,
            )
        )
    items.sort(key=lambda cp: (cp.created_at, cp.name), reverse=True)
    return items


def restore_checkpoint(
    cage: CageRecord,
    selector: str,
    *,
    create_backup: bool = True,
) -> tuple[CheckpointInfo, CheckpointInfo | None]:
    """Restore a checkpoint back into the cage, optionally updating the rolling `pre-restore` slot.

    Staging `pre-restore` in a temp sibling directory and swapping after the restore completes
    ensures even `restore <cage> pre-restore` never clobbers its own source and can toggle cleanly.
    """
    chosen = _find_checkpoint(cage, selector)

    staging_dir: Path | None = None
    staged_info: CheckpointInfo | None = None
    if create_backup:
        live_sources = [
            cage.root_dir / validate_cage_relative_path(rel)
            for rel in chosen.source_paths
            if (cage.root_dir / validate_cage_relative_path(rel)).exists()
        ]
        if live_sources:
            staging_dir = cage.checkpoints_dir / f".{PRE_RESTORE_NAME}.staging"
            if staging_dir.exists():
                shutil.rmtree(staging_dir)
            staged_info = _write_checkpoint_dir(
                cage,
                staging_dir,
                PRE_RESTORE_NAME,
                PRE_RESTORE_NAME,
                live_sources,
                datetime.now(UTC),
            )

    try:
        files_root = chosen.path / "files"
        for rel in chosen.source_paths:
            validated = validate_cage_relative_path(rel)
            src = files_root / validated
            dest = cage.root_dir / validated
            if not src.exists():
                continue
            if src.is_dir():
                if dest.exists():
                    shutil.rmtree(dest)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(src, dest)
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dest)
    except BaseException:
        if staging_dir is not None and staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)
        raise

    backup_info: CheckpointInfo | None = None
    if staging_dir is not None and staged_info is not None:
        final_backup = cage.checkpoints_dir / PRE_RESTORE_NAME
        if final_backup.exists():
            shutil.rmtree(final_backup)
        staging_dir.rename(final_backup)
        backup_info = CheckpointInfo(
            name=PRE_RESTORE_NAME,
            label=PRE_RESTORE_NAME,
            created_at=staged_info.created_at,
            source_paths=staged_info.source_paths,
            file_count=staged_info.file_count,
            total_bytes=staged_info.total_bytes,
            path=final_backup,
        )

    return chosen, backup_info


def delete_checkpoint(cage: CageRecord, selector: str) -> CheckpointInfo:
    """Permanently delete a saved checkpoint by exact name or label."""
    chosen = _find_checkpoint(cage, selector)
    shutil.rmtree(chosen.path)
    return chosen


def _find_checkpoint(cage: CageRecord, selector: str) -> CheckpointInfo:
    checkpoints = list_checkpoints(cage)
    if not checkpoints:
        raise SaveError(f"No checkpoints exist for '{cage.config.alias}'.")

    if selector == "latest":
        return checkpoints[0]
    for cp in checkpoints:
        if cp.name == selector or cp.label == selector:
            return cp
    lowered = selector.lower()
    for cp in checkpoints:
        if cp.label.lower() == lowered or cp.name.lower().endswith(f"_{lowered}"):
            return cp
    raise SaveError(f"Checkpoint {selector!r} not found for '{cage.config.alias}'.")


def _ignore_checkpoint_bloat(directory: str, names: list[str]) -> set[str]:
    """Skip cache, log, and crash-dump subdirectories during checkpoint copying."""
    parent = Path(directory)
    ignored: set[str] = set()
    for name in names:
        if name.lower() in _IGNORED_CHECKPOINT_SUBDIRS and (parent / name).is_dir():
            ignored.add(name)
    return ignored


def resolve_saves_shell_dir(cage: CageRecord) -> Path:
    """Pick the most relevant directory to open for interactive save inspection."""
    if cage.config.saves_path:
        pinned = (cage.root_dir / cage.config.saves_path).resolve()
        if pinned.exists() and cage.root_dir.resolve() in pinned.parents:
            return pinned if pinned.is_dir() else pinned.parent

    candidates = discover_save_candidates(cage)
    if candidates:
        first = candidates[0]
        return first if first.is_dir() else first.parent

    app_saves = _discover_app_save_dirs(cage)
    if app_saves:
        return cage.root_dir / app_saves[0]

    steamuser = cage.prefix_dir / "pfx" / "drive_c" / "users" / "steamuser"
    if steamuser.is_dir():
        return steamuser
    return cage.root_dir


def open_saves_shell(cage: CageRecord, *, locked: bool = False) -> int:
    """Spawn an interactive user shell inside the cage's save directory."""
    target_dir = resolve_saves_shell_dir(cage)
    shell = os.environ.get("SHELL") or "/bin/bash"
    lock_note = " (vault will auto-lock when you exit)" if locked else ""
    print(f"Opening save shell for '{cage.config.alias}' at: {target_dir}")
    print(f"Type 'exit' when finished{lock_note}.")
    proc = subprocess.run([shell], cwd=target_dir, check=False)
    return proc.returncode


def _resolve_checkpoint_sources(cage: CageRecord) -> list[Path]:
    if cage.config.saves_path:
        pinned = (cage.root_dir / cage.config.saves_path).resolve()
        if pinned.exists() and cage.root_dir.resolve() in pinned.parents:
            return [pinned]

    sources = list(discover_save_candidates(cage))
    seen = {p.resolve() for p in sources}
    for rel in _discover_app_save_dirs(cage):
        path = (cage.root_dir / rel).resolve()
        if path not in seen:
            seen.add(path)
            sources.append(cage.root_dir / rel)
    return sources


def _discover_app_save_dirs(cage: CageRecord) -> list[str]:
    if not cage.app_dir.is_dir():
        return []
    found: list[str] = []
    for path in sorted(cage.app_dir.rglob("*")):
        if not path.is_dir():
            continue
        if path.name.lower() in _APP_SAVE_DIR_NAMES:
            if any(child.is_file() for child in path.rglob("*")):
                found.append(path.relative_to(cage.root_dir).as_posix())
    return found


def _find_recent_candidate_files(cage: CageRecord, *, limit: int) -> list[RecentSaveFile]:
    search_roots = [
        cage.prefix_dir / "pfx" / "drive_c" / "users" / "steamuser",
        cage.app_dir,
    ]
    files: list[RecentSaveFile] = []
    for root in search_roots:
        if not root.is_dir():
            continue
        for item in root.rglob("*"):
            if not item.is_file() or item.is_symlink():
                continue
            if item.suffix.lower() in (".exe", ".dll", ".pak", ".bin", ".so"):
                continue
            try:
                st = item.stat()
            except OSError:
                continue
            if st.st_size > _MAX_RECENT_FILE_BYTES:
                continue
            files.append(
                RecentSaveFile(
                    rel_path=item.relative_to(cage.root_dir).as_posix(),
                    size_bytes=st.st_size,
                    mtime=st.st_mtime,
                )
            )
    files.sort(key=lambda f: f.mtime, reverse=True)
    return files[:limit]
