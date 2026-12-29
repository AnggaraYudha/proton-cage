"""Unit tests for Steam library (`libraryfolders.vdf`) and Proton discovery."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from proton_cage.proton import (
    ProtonBuild,
    discover_steam_environment,
    find_steam_root,
    parse_library_folders_vdf,
    select_proton,
)


class ProtonDiscoveryTests(unittest.TestCase):
    def test_parse_library_folders_vdf_extracts_unique_paths(self) -> None:
        sample = """
        "libraryfolders"
        {
            "0"
            {
                "path"      "/home/user/.steam/debian-installation"
                "label"     ""
            }
            "1"
            {
                "path"      "/mnt/games/SteamLibrary"
            }
            "2"
            {
                "path"      "/mnt/games/SteamLibrary"
            }
        }
        """
        paths = parse_library_folders_vdf(sample)
        self.assertEqual(
            paths,
            [
                Path("/home/user/.steam/debian-installation"),
                Path("/mnt/games/SteamLibrary"),
            ],
        )

    def test_discover_finds_official_custom_and_secondary_library_sniper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            steam_root = root / "steam"
            secondary = root / "games_lib"

            (steam_root / "steamapps" / "common" / "Proton - Experimental").mkdir(parents=True)
            (steam_root / "steamapps" / "common" / "Proton - Experimental" / "proton").write_text(
                "#!/usr/bin/env python3\n", encoding="utf-8"
            )
            (steam_root / "compatibilitytools.d" / "GE-Proton9-20").mkdir(parents=True)
            (steam_root / "compatibilitytools.d" / "GE-Proton9-20" / "proton").write_text(
                "#!/usr/bin/env python3\n", encoding="utf-8"
            )

            # Secondary Steam library holds another Proton build and Sniper runtime.
            (secondary / "steamapps" / "common" / "Proton 9.0").mkdir(parents=True)
            (secondary / "steamapps" / "common" / "Proton 9.0" / "proton").write_text(
                "#!/usr/bin/env python3\n", encoding="utf-8"
            )
            (secondary / "steamapps" / "common" / "SteamLinuxRuntime_sniper").mkdir(parents=True)
            (
                secondary / "steamapps" / "common" / "SteamLinuxRuntime_sniper" / "_v2-entry-point"
            ).write_text("", encoding="utf-8")

            (steam_root / "steamapps" / "libraryfolders.vdf").write_text(
                f'"libraryfolders"\n{{\n  "1"\n  {{\n    "path" "{secondary}"\n  }}\n}}\n',
                encoding="utf-8",
            )

            env = discover_steam_environment(steam_root)
            names = [b.display_name for b in env.proton_builds]
            self.assertEqual(
                names,
                ["Proton - Experimental", "Proton 9.0", "GE-Proton9-20 (custom)"],
            )
            self.assertEqual(
                env.sniper_runtime,
                (secondary / "steamapps" / "common" / "SteamLinuxRuntime_sniper").resolve(),
            )

    def test_select_proton_prefers_experimental_and_supports_case_insensitive_lookup(self) -> None:
        builds = [
            ProtonBuild("Proton 9.0", Path("/p9")),
            ProtonBuild("Proton - Experimental", Path("/pexp")),
            ProtonBuild("GE-Proton9-20", Path("/ge"), is_custom=True),
        ]
        self.assertEqual(select_proton(builds).name, "Proton - Experimental")
        self.assertEqual(select_proton(builds, "ge-proton9-20").name, "GE-Proton9-20")

        with self.assertRaises(ValueError):
            select_proton(builds, "NonExistent")

    def test_find_steam_root_uses_override_or_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            steam_dir = fake_home / ".steam" / "debian-installation"
            (steam_dir / "steamapps").mkdir(parents=True)

            self.assertEqual(find_steam_root(home=fake_home), steam_dir.resolve())
            self.assertIsNone(find_steam_root(override=fake_home / "missing"))


if __name__ == "__main__":
    unittest.main()
