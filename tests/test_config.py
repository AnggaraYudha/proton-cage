"""Unit tests for atomic TOML configuration persistence."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from proton_cage.config import (
    CageConfig,
    GlobalConfig,
    UninstallPolicy,
    load_cage_config,
    load_global_config,
    save_cage_config,
    save_global_config,
)
from proton_cage.sandbox import DisplayMode


class ConfigTests(unittest.TestCase):
    def test_global_config_defaults_and_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            defaults = load_global_config(root)
            self.assertIsNone(defaults.default_proton)
            self.assertEqual(defaults.default_display, DisplayMode.WAYLAND)
            self.assertEqual(defaults.default_uninstall_policy, UninstallPolicy.ASK)

            saved = GlobalConfig(
                default_proton="Proton - Experimental",
                default_display=DisplayMode.COMPAT,
                default_uninstall_policy=UninstallPolicy.KEEP_SAVES,
                steam_root="/mnt/steam",
            )
            save_global_config(root, saved)
            reloaded = load_global_config(root)
            self.assertEqual(reloaded, saved)

    def test_cage_config_roundtrip_handles_special_characters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            toml_path = Path(tmp) / "cage.toml"
            cfg = CageConfig(
                id="c_ab12cd34",
                alias='Indie "Demo" \\ v1',
                created_at="2026-12-29T09:00:00+00:00",
                main_exe="app/Sub Folder/Game.exe",
                proton="Proton 9.0",
                network=True,
                display=DisplayMode.WAYLAND,
                saves_path="prefix/pfx/drive_c/users/steamuser/Documents/My Games",
            )
            save_cage_config(toml_path, cfg)
            loaded = load_cage_config(toml_path)
            self.assertEqual(loaded, cfg)


if __name__ == "__main__":
    unittest.main()
