"""Unit tests for opaque-ID CageRegistry, CLI lifecycle, and transparent removal."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from proton_cage import cli
from proton_cage.registry import (
    CageRegistry,
    RegistryError,
    discover_executables,
    format_bytes,
    validate_cage_relative_path,
)
from proton_cage.sandbox import DisplayMode


class RegistryTests(unittest.TestCase):
    def test_create_rename_config_and_opaque_id_invariance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg = CageRegistry(root / "cages", root / "archived-saves")

            created = reg.create_cage("Alpha Demo", network=False)
            self.assertRegex(created.config.id, r"^c_[0-9a-f]{8}$")
            self.assertEqual(created.root_dir.name, created.config.id)
            self.assertNotIn("Alpha", created.root_dir.name)

            # Duplicate alias (case-insensitive) is rejected.
            with self.assertRaises(RegistryError):
                reg.create_cage("alpha demo")

            # Rename updates only metadata alias; opaque folder never changes.
            renamed = reg.rename_cage("Alpha Demo", "Study Tool")
            self.assertEqual(renamed.root_dir, created.root_dir)
            self.assertEqual(renamed.config.alias, "Study Tool")
            self.assertEqual(reg.get_cage(created.config.id).config.alias, "Study Tool")

            updated = reg.update_config(
                "Study Tool",
                network=True,
                proton="Proton 9.0",
                display=DisplayMode.COMPAT,
                main_exe="app/tool.exe",
            )
            self.assertTrue(updated.config.network)
            self.assertEqual(updated.config.proton, "Proton 9.0")
            self.assertEqual(updated.config.display, DisplayMode.COMPAT)
            self.assertEqual(updated.config.main_exe, "app/tool.exe")

    def test_validate_cage_relative_path_blocks_escape(self) -> None:
        self.assertEqual(validate_cage_relative_path(r"app\Bin\Game.exe"), "app/Bin/Game.exe")
        for bad in ("/etc/passwd", "../evil.exe", "app/../../home/user", "home/foo.exe"):
            with self.assertRaises(RegistryError):
                validate_cage_relative_path(bad)

    def test_discover_executables_prioritizes_primary_over_crash_handler(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg = CageRegistry(root / "cages", root / "archived-saves")
            cage = reg.create_cage("UnityApp")
            (cage.app_dir / "UnityCrashHandler64.exe").write_bytes(b"mz")
            (cage.app_dir / "MyApp.exe").write_bytes(b"mz")
            (cage.app_dir / "tools").mkdir()
            (cage.app_dir / "tools" / "helper.exe").write_bytes(b"mz")

            exes = discover_executables(cage)
            self.assertEqual(exes[0], "app/MyApp.exe")
            self.assertEqual(exes[-1], "app/UnityCrashHandler64.exe")

    def test_remove_with_keep_saves_archives_detected_saves_and_wipes_cage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg = CageRegistry(root / "cages", root / "archived-saves")
            cage = reg.create_cage("SaveTest")

            # Seed a realistic Unity AppData/LocalLow save file + Wine noise folder.
            save_file = (
                cage.prefix_dir
                / "pfx"
                / "drive_c"
                / "users"
                / "steamuser"
                / "AppData"
                / "LocalLow"
                / "StudioX"
                / "Slot1.sav"
            )
            save_file.parent.mkdir(parents=True)
            save_file.write_text("checkpoint=boss1", encoding="utf-8")

            noise = (
                cage.prefix_dir
                / "pfx"
                / "drive_c"
                / "users"
                / "steamuser"
                / "AppData"
                / "Local"
                / "Temp"
                / "ignore.tmp"
            )
            noise.parent.mkdir(parents=True)
            noise.write_text("junk", encoding="utf-8")

            preview = reg.inspect_removal("SaveTest")
            self.assertGreater(preview.total_bytes, 0)
            self.assertEqual(len(preview.save_candidates), 1)
            self.assertEqual(preview.save_candidates[0].name, "StudioX")

            archive_dir = reg.remove_cage("SaveTest", keep_saves=True)
            self.assertFalse(cage.root_dir.exists())
            self.assertIsNotNone(archive_dir)
            assert archive_dir is not None
            self.assertTrue((archive_dir / "manifest.toml").is_file())
            archived_save = (
                archive_dir
                / "prefix"
                / "pfx"
                / "drive_c"
                / "users"
                / "steamuser"
                / "AppData"
                / "LocalLow"
                / "StudioX"
                / "Slot1.sav"
            )
            self.assertEqual(archived_save.read_text(encoding="utf-8"), "checkpoint=boss1")

    def test_cli_create_from_dir_list_rename_config_and_remove(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_app = root / "portable_build"
            src_app.mkdir()
            (src_app / "Game.exe").write_bytes(b"MZ")

            data_dir = root / "data"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(
                    ["create", "Demo", "--from-dir", str(src_app)],
                    data_root=data_dir,
                    input_fn=lambda _: "n",
                    interactive=True,
                )
            self.assertEqual(rc, 0)
            self.assertIn("MainEXE: app/Game.exe", buf.getvalue())

            buf_list = io.StringIO()
            with redirect_stdout(buf_list):
                self.assertEqual(cli.main(["list"], data_root=data_dir), 0)
            self.assertIn("Demo", buf_list.getvalue())
            self.assertIn("app/Game.exe", buf_list.getvalue())

            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["rename", "Demo", "Renamed"], data_root=data_dir), 0)
                self.assertEqual(
                    cli.main(["config", "Renamed", "--net", "on"], data_root=data_dir), 0
                )
                self.assertEqual(
                    cli.main(["remove", "Renamed", "--wipe", "--yes"], data_root=data_dir), 0
                )

            buf_empty = io.StringIO()
            with redirect_stdout(buf_empty):
                self.assertEqual(cli.main(["list"], data_root=data_dir), 0)
            self.assertIn("No cages configured yet.", buf_empty.getvalue())

    def test_format_bytes(self) -> None:
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(2048), "2.0 KB")
        self.assertEqual(format_bytes(5 * 1024 * 1024), "5.0 MB")

    def test_cli_run_parses_options_after_cage_name_and_forwards_exe_args(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(
            ["run", "my-app", "--display", "compat", "--debug", "--net", "--", "-windowed", "-dx11"]
        )
        self.assertEqual(args.cage, "my-app")
        self.assertEqual(args.display, "compat")
        self.assertTrue(args.debug)
        self.assertTrue(args.network)
        self.assertEqual(args.exe_args, ["-windowed", "-dx11"])


if __name__ == "__main__":
    unittest.main()
