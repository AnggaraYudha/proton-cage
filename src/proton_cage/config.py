"""Domain configuration models and crash-safe atomic TOML persistence."""

from __future__ import annotations

import json
import os
import tempfile
import tomllib
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from proton_cage.sandbox import DisplayMode


class UninstallPolicy(StrEnum):
    ASK = "ask"
    KEEP_SAVES = "keep-saves"
    WIPE = "wipe"


class VaultAuthMode(StrEnum):
    KEYRING = "keyring"
    CUSTOM = "custom"


@dataclass(frozen=True)
class GlobalConfig:
    default_proton: str | None = None
    default_display: DisplayMode = DisplayMode.WAYLAND
    default_uninstall_policy: UninstallPolicy = UninstallPolicy.ASK
    vault_auth_mode: VaultAuthMode = VaultAuthMode.KEYRING
    steam_root: str | None = None


@dataclass(frozen=True)
class CageConfig:
    id: str
    alias: str
    created_at: str
    main_exe: str | None = None
    proton: str | None = None
    network: bool = False
    display: DisplayMode = DisplayMode.WAYLAND
    saves_path: str | None = None


def default_data_root() -> Path:
    """Return the root data directory (`~/.local/share/proton-cage` unless overridden)."""
    override = os.environ.get("PROTON_CAGE_DATA_DIR")
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".local" / "share" / "proton-cage").resolve()


def atomic_write_text(path: Path, content: str) -> None:
    """Write text crash-safely via same-directory temp file + fsync + `os.replace`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def serialize_flat_toml(fields: dict[str, Any]) -> str:
    """Serialize a flat key-value mapping into valid TOML 1.0 (omitting None values)."""
    lines: list[str] = []
    for key, value in fields.items():
        if value is None:
            continue
        if isinstance(value, bool):
            encoded = "true" if value else "false"
        elif isinstance(value, int):
            encoded = str(value)
        elif isinstance(value, str):
            # JSON string encoding produces valid, escaped TOML basic strings.
            encoded = json.dumps(value, ensure_ascii=False)
        else:
            raise TypeError(f"Unsupported TOML value type for {key!r}: {type(value).__name__}")
        lines.append(f"{key} = {encoded}")
    return "\n".join(lines) + ("\n" if lines else "")


def load_global_config(data_root: Path) -> GlobalConfig:
    """Load `config.toml` from `data_root`, returning defaults if not yet created."""
    config_path = data_root / "config.toml"
    if not config_path.is_file():
        return GlobalConfig()
    raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    return GlobalConfig(
        default_proton=_opt_str(raw.get("default_proton")),
        default_display=_parse_display(raw.get("default_display")),
        default_uninstall_policy=_parse_uninstall_policy(raw.get("default_uninstall_policy")),
        vault_auth_mode=_parse_vault_auth_mode(raw.get("vault_auth_mode")),
        steam_root=_opt_str(raw.get("steam_root")),
    )


def save_global_config(data_root: Path, config: GlobalConfig) -> Path:
    """Atomically persist `GlobalConfig` to `<data_root>/config.toml`."""
    config_path = data_root / "config.toml"
    text = serialize_flat_toml(
        {
            "default_proton": config.default_proton,
            "default_display": config.default_display.value,
            "default_uninstall_policy": config.default_uninstall_policy.value,
            "vault_auth_mode": config.vault_auth_mode.value,
            "steam_root": config.steam_root,
        }
    )
    atomic_write_text(config_path, text)
    return config_path


def load_cage_config(cage_toml: Path) -> CageConfig:
    """Parse a per-cage `cage.toml` into an immutable `CageConfig`."""
    raw = tomllib.loads(cage_toml.read_text(encoding="utf-8"))
    return CageConfig(
        id=str(raw["id"]),
        alias=str(raw["alias"]),
        created_at=str(raw["created_at"]),
        main_exe=_opt_str(raw.get("main_exe")),
        proton=_opt_str(raw.get("proton")),
        network=bool(raw.get("network", False)),
        display=_parse_display(raw.get("display")),
        saves_path=_opt_str(raw.get("saves_path")),
    )


def save_cage_config(cage_toml: Path, config: CageConfig) -> Path:
    """Atomically persist a `CageConfig` to `cage.toml`."""
    text = serialize_flat_toml(
        {
            "id": config.id,
            "alias": config.alias,
            "created_at": config.created_at,
            "main_exe": config.main_exe,
            "proton": config.proton,
            "network": config.network,
            "display": config.display.value,
            "saves_path": config.saves_path,
        }
    )
    atomic_write_text(cage_toml, text)
    return cage_toml


def _opt_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _parse_display(value: Any) -> DisplayMode:
    if value is None:
        return DisplayMode.WAYLAND
    return DisplayMode(str(value))


def _parse_uninstall_policy(value: Any) -> UninstallPolicy:
    if value is None:
        return UninstallPolicy.ASK
    return UninstallPolicy(str(value))


def _parse_vault_auth_mode(value: Any) -> VaultAuthMode:
    if value is None:
        return VaultAuthMode.KEYRING
    return VaultAuthMode(str(value))
