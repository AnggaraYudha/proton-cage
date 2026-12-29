"""Opaque-ID cage storage, alias resolution, save discovery, and transparent removal."""

from __future__ import annotations

import os
import secrets
import shutil
import zipfile
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from proton_cage.config import (
    CageConfig,
    atomic_write_text,
    load_cage_config,
    save_cage_config,
    serialize_flat_toml,
)
from proton_cage.sandbox import DisplayMode

# Standard Windows/Wine skeleton folders under AppData that do not hold user save files.
_IGNORED_APPDATA_DIRS = frozenset({"microsoft", "temp", "packages", "wine", "low"})

# Helper binaries often bundled alongside games; kept visible but sorted after real game EXEs.
_SECONDARY_EXE_KEYWORDS = ("crashhandler", "unins", "redist", "vcredist", "dxsetup", "setup")


class RegistryError(ValueError):
    """Raised on invalid cage aliases, duplicates, missing cages, or unsafe relative paths."""


@dataclass(frozen=True)
class CageRecord:
    config: CageConfig
    root_dir: Path

    @property
    def cage_toml(self) -> Path:
        return self.root_dir / "cage.toml"

    @property
    def app_dir(self) -> Path:
        return self.root_dir / "app"

    @property
    def prefix_dir(self) -> Path:
        return self.root_dir / "prefix"

    @property
    def home_dir(self) -> Path:
        return self.root_dir / "home"

    @property
    def steam_stub_dir(self) -> Path:
        return self.root_dir / "steam-stub"

    @property
    def checkpoints_dir(self) -> Path:
        return self.root_dir / "checkpoints"


@dataclass(frozen=True)
class RemovalPreview:
    cage: CageRecord
    total_bytes: int
    save_candidates: tuple[Path, ...]


class CageRegistry:
    """Manages persistent cages under an arbitrary root (normal storage or mounted vault)."""

    def __init__(self, cages_dir: Path, archived_saves_dir: Path) -> None:
        self.cages_dir = cages_dir
        self.archived_saves_dir = archived_saves_dir

    def create_cage(
        self,
        alias: str,
        *,
        network: bool = False,
        proton: str | None = None,
        display: DisplayMode = DisplayMode.WAYLAND,
        main_exe: str | None = None,
    ) -> CageRecord:
        clean_alias = validate_alias(alias)
        self._ensure_alias_unique(clean_alias)

        validated_exe = validate_cage_relative_path(main_exe) if main_exe else None
        cage_id = self._generate_unique_id()
        cage_root = self.cages_dir / cage_id

        cage_root.mkdir(parents=True, exist_ok=False)
        os.chmod(cage_root, 0o700)
        for subdir in ("app", "prefix", "home", "steam-stub", "checkpoints"):
            (cage_root / subdir).mkdir()

        config = CageConfig(
            id=cage_id,
            alias=clean_alias,
            created_at=datetime.now(UTC).isoformat(timespec="seconds"),
            main_exe=validated_exe,
            proton=proton,
            network=network,
            display=display,
        )
        record = CageRecord(config=config, root_dir=cage_root)
        save_cage_config(record.cage_toml, config)
        return record

    def list_cages(self) -> list[CageRecord]:
        if not self.cages_dir.is_dir():
            return []
        records: list[CageRecord] = []
        for entry in sorted(self.cages_dir.iterdir()):
            toml_path = entry / "cage.toml"
            if entry.is_dir() and toml_path.is_file():
                records.append(CageRecord(config=load_cage_config(toml_path), root_dir=entry))
        return sorted(records, key=lambda r: r.config.alias.lower())

    def get_cage(self, identifier: str) -> CageRecord:
        key = identifier.strip()
        if not key:
            raise RegistryError("Cage name or ID must not be empty.")

        cages = self.list_cages()
        for record in cages:
            if record.config.alias == key or record.config.id == key:
                return record
        lowered = key.lower()
        for record in cages:
            if record.config.alias.lower() == lowered:
                return record
        raise RegistryError(f"Cage {identifier!r} not found.")

    def rename_cage(self, identifier: str, new_alias: str) -> CageRecord:
        record = self.get_cage(identifier)
        clean_alias = validate_alias(new_alias)
        if clean_alias.lower() != record.config.alias.lower():
            self._ensure_alias_unique(clean_alias)

        updated = replace(record.config, alias=clean_alias)
        save_cage_config(record.cage_toml, updated)
        return CageRecord(config=updated, root_dir=record.root_dir)

    def update_config(
        self,
        identifier: str,
        *,
        network: bool | None = None,
        proton: str | None = None,
        clear_proton: bool = False,
        display: DisplayMode | None = None,
        main_exe: str | None = None,
        saves_path: str | None = None,
    ) -> CageRecord:
        record = self.get_cage(identifier)
        cfg = record.config

        new_network = cfg.network if network is None else network
        new_proton = None if clear_proton else (cfg.proton if proton is None else proton)
        new_display = cfg.display if display is None else display
        new_exe = cfg.main_exe if main_exe is None else validate_cage_relative_path(main_exe)
        new_saves = (
            cfg.saves_path if saves_path is None else validate_cage_relative_path(saves_path)
        )

        updated = replace(
            cfg,
            network=new_network,
            proton=new_proton,
            display=new_display,
            main_exe=new_exe,
            saves_path=new_saves,
        )
        save_cage_config(record.cage_toml, updated)
        return CageRecord(config=updated, root_dir=record.root_dir)

    def copy_dir_into_app(self, cage: CageRecord, source_dir: Path) -> None:
        """Copy an existing portable directory's contents cleanly into `<cage>/app/`."""
        resolved = source_dir.expanduser().resolve()
        if not resolved.is_dir():
            raise RegistryError(f"Source directory not found: {resolved}")
        shutil.copytree(resolved, cage.app_dir, dirs_exist_ok=True, symlinks=False)

    def inspect_removal(self, identifier: str) -> RemovalPreview:
        record = self.get_cage(identifier)
        total_bytes = _directory_size_bytes(record.root_dir)
        saves = tuple(discover_save_candidates(record))
        return RemovalPreview(cage=record, total_bytes=total_bytes, save_candidates=saves)

    def remove_cage(self, identifier: str, *, keep_saves: bool) -> Path | None:
        preview = self.inspect_removal(identifier)
        record = preview.cage
        archive_dir: Path | None = None

        if keep_saves and preview.save_candidates:
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
            archive_dir = self.archived_saves_dir / f"{record.config.id}_{stamp}"
            archive_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(archive_dir, 0o700)

            for candidate in preview.save_candidates:
                rel = candidate.relative_to(record.root_dir)
                dest = archive_dir / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                if candidate.is_dir():
                    shutil.copytree(candidate, dest, dirs_exist_ok=True)
                else:
                    shutil.copy2(candidate, dest)

            manifest = serialize_flat_toml(
                {
                    "id": record.config.id,
                    "alias": record.config.alias,
                    "archived_at": datetime.now(UTC).isoformat(timespec="seconds"),
                }
            )
            atomic_write_text(archive_dir / "manifest.toml", manifest)

        shutil.rmtree(record.root_dir)
        return archive_dir

    def _ensure_alias_unique(self, alias: str) -> None:
        lowered = alias.lower()
        for existing in self.list_cages():
            if existing.config.alias.lower() == lowered:
                raise RegistryError(f"A cage named {alias!r} already exists.")

    def _generate_unique_id(self) -> str:
        for _ in range(32):
            candidate = f"c_{secrets.token_hex(4)}"
            if not (self.cages_dir / candidate).exists():
                return candidate
        raise RuntimeError("Failed to generate a unique opaque cage ID.")


def validate_alias(alias: str) -> str:
    clean = alias.strip()
    if not clean:
        raise RegistryError("Cage alias must not be empty.")
    if any(ch in clean for ch in ("/", "\\", "\x00")) or ".." in clean:
        raise RegistryError(f"Invalid characters in cage alias: {alias!r}")
    return clean


def validate_cage_relative_path(rel_path: str) -> str:
    """Ensure executable/save paths stay strictly inside `app/` or `prefix/`."""
    normalized = rel_path.strip().replace("\\", "/")
    if not normalized or normalized.startswith("/"):
        raise RegistryError(f"Cage path must be relative to the cage root: {rel_path!r}")

    pure = PurePosixPath(normalized)
    if ".." in pure.parts:
        raise RegistryError(f"Path traversal ('..') is forbidden: {rel_path!r}")
    if not pure.parts or pure.parts[0] not in ("app", "prefix"):
        raise RegistryError(f"Cage path must start with 'app/' or 'prefix/': {rel_path!r}")
    return pure.as_posix()


def discover_executables(cage: CageRecord) -> list[str]:
    """List `.exe` files inside `<cage>/app/`, sorting likely primary game EXEs first."""
    if not cage.app_dir.is_dir():
        return []
    found: list[str] = []
    for path in cage.app_dir.rglob("*"):
        if path.is_file() and path.suffix.lower() == ".exe":
            rel = path.relative_to(cage.root_dir).as_posix()
            found.append(rel)

    def sort_key(rel: str) -> tuple[int, int, str]:
        name = PurePosixPath(rel).name.lower()
        is_secondary = 1 if any(kw in name for kw in _SECONDARY_EXE_KEYWORDS) else 0
        depth = len(PurePosixPath(rel).parts)
        return (is_secondary, depth, rel.lower())

    return sorted(found, key=sort_key)


def discover_save_candidates(cage: CageRecord) -> list[Path]:
    """Locate probable save directories inside a cage's isolated Wine prefix."""
    candidates: list[Path] = []
    seen: set[Path] = set()

    if cage.config.saves_path:
        pinned = (cage.root_dir / cage.config.saves_path).resolve()
        if pinned.exists() and cage.root_dir.resolve() in pinned.parents:
            candidates.append(pinned)
            seen.add(pinned)

    steamuser = cage.prefix_dir / "pfx" / "drive_c" / "users" / "steamuser"
    appdata_roots = (
        steamuser / "AppData" / "LocalLow",
        steamuser / "AppData" / "Roaming",
        steamuser / "AppData" / "Local",
    )
    for root in appdata_roots:
        if not root.is_dir():
            continue
        for entry in sorted(root.iterdir()):
            if entry.name.lower() in _IGNORED_APPDATA_DIRS:
                continue
            resolved = entry.resolve()
            if resolved not in seen and _contains_files(entry):
                seen.add(resolved)
                candidates.append(entry)

    for user_dir in (steamuser / "Documents", steamuser / "Saved Games"):
        if not user_dir.is_dir():
            continue
        for entry in sorted(user_dir.iterdir()):
            resolved = entry.resolve()
            if resolved not in seen and _contains_files(entry):
                seen.add(resolved)
                candidates.append(entry)

    return candidates


def format_bytes(num_bytes: int) -> str:
    """Format a byte count into a compact human-readable string."""
    size = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} TB"


def move_cage(
    source_reg: CageRegistry,
    dest_reg: CageRegistry,
    identifier: str,
) -> CageRecord:
    """Crash-safely migrate a cage between normal storage and the encrypted vault.

    Uses copy-then-delete (instead of `os.rename`) because normal storage (ext4) and the
    mounted vault (FUSE tmpfs) live on different filesystems.
    """
    record = source_reg.get_cage(identifier)
    dest_reg._ensure_alias_unique(record.config.alias)

    dest_dir = dest_reg.cages_dir / record.config.id
    if dest_dir.exists():
        raise RegistryError(f"Destination cage ID collision: {dest_dir}")

    dest_reg.cages_dir.mkdir(parents=True, exist_ok=True)
    try:
        shutil.copytree(record.root_dir, dest_dir, symlinks=True)
        os.chmod(dest_dir, 0o700)
        if not (dest_dir / "cage.toml").is_file():
            raise RegistryError("Migrated cage is missing cage.toml; aborting delete of source.")
    except BaseException:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise

    shutil.rmtree(record.root_dir)
    return CageRecord(config=record.config, root_dir=dest_dir)


def export_cage_app(cage: CageRecord, destination: Path) -> Path:
    """Export `<cage>/app/` with normal filenames to a regular folder or `.zip` archive."""
    if not cage.app_dir.is_dir() or not any(cage.app_dir.rglob("*")):
        raise RegistryError(f"Cage '{cage.config.alias}' has no files in app/ to export.")

    dest = destination.expanduser().resolve()
    if dest.suffix.lower() == ".zip":
        if dest.exists():
            raise RegistryError(f"Destination archive already exists: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in sorted(cage.app_dir.rglob("*")):
                rel = item.relative_to(cage.app_dir).as_posix()
                if item.is_dir():
                    continue
                zf.write(item, arcname=rel)
        return dest

    if dest.exists():
        raise RegistryError(f"Destination directory already exists: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(cage.app_dir, dest, symlinks=False)
    return dest


def _contains_files(path: Path) -> bool:
    if path.is_file():
        return True
    if not path.is_dir():
        return False
    return any(p.is_file() for p in path.rglob("*"))


def _directory_size_bytes(path: Path) -> int:
    total = 0
    for item in path.rglob("*"):
        if item.is_file() and not item.is_symlink():
            try:
                total += item.stat().st_size
            except OSError:
                continue
    return total
