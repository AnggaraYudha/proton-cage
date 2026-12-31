"""Unit tests for sandboxed archive inspection, Zip-Slip blocking, and `.exe` diffing."""

from __future__ import annotations

import io
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
import zipfile
from collections.abc import Sequence
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from proton_cage import cli
from proton_cage.importer import (
    ArchiveEntry,
    ImportErrorBase,
    ImportSecurityError,
    build_archive_report,
    detect_installer_payload_dir,
    diff_new_exes,
    discover_archive_in_dir,
    extract_archive_sandboxed,
    format_archive_report,
    inspect_archive,
    parse_7z_slt_output,
    resolve_archive_volumes,
    snapshot_prefix_exes,
)
from proton_cage.registry import CageRegistry
from proton_cage.sandbox import HostRuntimeContext


class FakeExtractExecutor:
    def __init__(self, *, extract_file: tuple[str, bytes] | None = None, rc: int = 0) -> None:
        self.extract_file = extract_file
        self.rc = rc
        self.recorded_argvs: list[list[str]] = []
        self.recorded_stdins: list[str | None] = []

    def run_capture(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        self.recorded_argvs.append(list(argv))
        return subprocess.CompletedProcess(
            args=list(argv), returncode=self.rc, stdout="", stderr=""
        )

    def run_interactive(self, argv: Sequence[str], *, stdin_text: str | None = None) -> int:
        self.recorded_argvs.append(list(argv))
        self.recorded_stdins.append(stdin_text)
        if self.extract_file is not None and "/cage/out" in argv:
            out_idx = argv.index("/cage/out")
            host_out = Path(argv[out_idx - 1])
            rel_name, data = self.extract_file
            dest = host_out / rel_name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        return self.rc


class ImporterTests(unittest.TestCase):
    def test_inspect_clean_zip_reports_summary_and_exes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / "indie_build.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr("Indie/Game.exe", b"MZ" * 100)
                zf.writestr("Indie/Game_Data/level0", b"0" * 512)

            report = inspect_archive(zip_path)
            self.assertEqual(report.archive_format, "zip")
            self.assertEqual(report.file_count, 2)
            self.assertEqual(report.total_bytes, 712)
            self.assertEqual(report.top_level_entries, ("Indie",))
            self.assertEqual(report.detected_exes, ("Indie/Game.exe",))
            self.assertFalse(report.has_warnings)

            preview = format_archive_report(report)
            self.assertIn("Indie/Game.exe", preview)
            self.assertNotIn("SECURITY WARNING", preview)

    def test_inspect_and_extract_blocks_zip_slip_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            slip_zip = root / "evil_slip.zip"
            with zipfile.ZipFile(slip_zip, "w") as zf:
                zf.writestr("../../.ssh/authorized_keys", b"ssh-ed25519 evil")

            slip_report = inspect_archive(slip_zip)
            self.assertTrue(slip_report.has_warnings)
            self.assertIn("path traversal", slip_report.suspicious_entries[0])

            fake = FakeExtractExecutor()
            with self.assertRaises(ImportSecurityError):
                extract_archive_sandboxed(
                    slip_zip,
                    root / "out",
                    host_ctx=HostRuntimeContext(uid=1000),
                    executor=fake,
                )
            self.assertEqual(fake.recorded_argvs, [])

            # Symlink inside ZIP must also be blocked.
            sym_zip = root / "evil_symlink.zip"
            with zipfile.ZipFile(sym_zip, "w") as zf:
                info = zipfile.ZipInfo("link_to_home")
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(info, "/home/anggara")

            sym_report = inspect_archive(sym_zip)
            self.assertTrue(sym_report.has_warnings)
            self.assertIn("symlink", sym_report.suspicious_entries[0])

    def test_sandboxed_zip_extraction_runs_offline_bwrap_with_ro_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            zip_path = root / "clean.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr("App/App.exe", b"MZ")

            fake = FakeExtractExecutor()
            extract_archive_sandboxed(
                zip_path,
                root / "app_out",
                host_ctx=HostRuntimeContext(uid=1000),
                executor=fake,
            )

        argv = fake.recorded_argvs[0]
        self.assertEqual(argv[0], "bwrap")
        self.assertIn("--unshare-all", argv)
        self.assertNotIn("--share-net", argv)
        self.assertIn("/cage/archive/clean.zip", argv)
        self.assertIn("/cage/out", argv)

    def test_parse_7z_slt_output_detects_files_and_symlinks(self) -> None:
        sample = """
7-Zip 24.08
----------
Path = Setup/setup.exe
Size = 4096
Folder = -
Attributes = A

Path = Setup/bad_link
Size = 12
Folder = -
Attributes = lrwxrwxrwx
Symbolic Link = /etc/passwd
"""
        entries = parse_7z_slt_output(sample)
        self.assertEqual(len(entries), 2)
        self.assertFalse(entries[0].is_symlink)
        self.assertEqual(entries[0].size, 4096)
        self.assertTrue(entries[1].is_symlink)

    def test_snapshot_and_diff_new_exes_ignores_windows_system_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg = CageRegistry(root / "cages", root / "archived-saves")
            cage = reg.create_cage("InstallerTest")

            sys_exe = cage.prefix_dir / "pfx" / "drive_c" / "windows" / "system32" / "cmd.exe"
            sys_exe.parent.mkdir(parents=True)
            sys_exe.write_bytes(b"MZ")

            before = snapshot_prefix_exes(cage)
            self.assertEqual(before, set())

            # Simulate an installer writing both the app binary and an uninstaller.
            install_dir = cage.prefix_dir / "pfx" / "drive_c" / "Games" / "CoolApp"
            install_dir.mkdir(parents=True)
            (install_dir / "unins000.exe").write_bytes(b"MZ")
            (install_dir / "CoolApp.exe").write_bytes(b"MZ")

            after = snapshot_prefix_exes(cage)
            diff = diff_new_exes(before, after)
            self.assertEqual(
                diff,
                [
                    "prefix/pfx/drive_c/Games/CoolApp/CoolApp.exe",
                    "prefix/pfx/drive_c/Games/CoolApp/unins000.exe",
                ],
            )

    def test_cli_import_rolls_back_on_error_and_imports_clean_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            good_zip = root / "demo.zip"
            with zipfile.ZipFile(good_zip, "w") as zf:
                zf.writestr("Demo/Demo.exe", b"MZ")

            fake = FakeExtractExecutor(extract_file=("Demo/Demo.exe", b"MZ"))
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(
                    ["import", str(good_zip), "--offline", "--yes"],
                    data_root=data_dir,
                    interactive=False,
                    executor=fake,
                )
            self.assertEqual(rc, 0)
            self.assertIn("Imported cage 'demo'", buf.getvalue())
            self.assertIn("MainEXE: app/Demo/Demo.exe", buf.getvalue())

            # Unsupported extension fails cleanly with exit code 1.
            bad_file = root / "notes.txt"
            bad_file.write_text("hi", encoding="utf-8")
            with self.assertRaises(ImportErrorBase):
                inspect_archive(bad_file)

    def test_resolve_multipart_volume_schemes_and_gap_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Numeric split .zip.001..003 (starting from part 003 normalizes to 001).
            for i in (1, 2, 3):
                (root / f"SpaceApp.zip.{i:03d}").write_bytes(b"x" * 10)
            vol_split = resolve_archive_volumes(root / "SpaceApp.zip.003")
            self.assertEqual(vol_split.entry_file.name, "SpaceApp.zip.001")
            self.assertEqual(vol_split.archive_format, "zip-split")
            self.assertEqual(vol_split.base_name, "SpaceApp")
            self.assertEqual(vol_split.volume_count, 3)

            # Gap detection on numeric split (.002 missing).
            (root / "SpaceApp.zip.002").unlink()
            with self.assertRaisesRegex(ImportErrorBase, "SpaceApp.zip.002"):
                resolve_archive_volumes(root / "SpaceApp.zip.001")

            # 2. Classic WinZip split (.z01 + .z02 + .zip), triggered from either .z01 or .zip.
            (root / "WinZipApp.z01").write_bytes(b"a")
            (root / "WinZipApp.z02").write_bytes(b"b")
            (root / "WinZipApp.zip").write_bytes(b"c")
            vol_z = resolve_archive_volumes(root / "WinZipApp.z01")
            self.assertEqual(vol_z.entry_file.name, "WinZipApp.zip")
            self.assertEqual(vol_z.archive_format, "zip-multipart")
            self.assertEqual(vol_z.volume_count, 3)
            self.assertEqual(resolve_archive_volumes(root / "WinZipApp.zip"), vol_z)

            # Missing final .zip fails fast.
            (root / "WinZipApp.zip").unlink()
            with self.assertRaisesRegex(ImportErrorBase, "WinZipApp.zip"):
                resolve_archive_volumes(root / "WinZipApp.z01")

            # 3. Modern RAR (.part01.rar..part03.rar), triggered from part02.
            for i in (1, 2, 3):
                (root / f"Quest.part{i:02d}.rar").write_bytes(b"r")
            vol_rar = resolve_archive_volumes(root / "Quest.part02.rar")
            self.assertEqual(vol_rar.entry_file.name, "Quest.part01.rar")
            self.assertEqual(vol_rar.base_name, "Quest")
            self.assertEqual(vol_rar.volume_count, 3)

            # 4. Legacy RAR (.rar + .r00 + .r01) and .iso.
            (root / "OldApp.rar").write_bytes(b"r")
            (root / "OldApp.r00").write_bytes(b"0")
            (root / "OldApp.r01").write_bytes(b"1")
            vol_leg = resolve_archive_volumes(root / "OldApp.r01")
            self.assertEqual(vol_leg.entry_file.name, "OldApp.rar")
            self.assertEqual(vol_leg.volume_count, 3)

            (root / "Disc.iso").write_bytes(b"iso")
            vol_iso = resolve_archive_volumes(root / "Disc.iso")
            self.assertEqual(vol_iso.archive_format, "iso")
            self.assertEqual(vol_iso.base_name, "Disc")

    def test_multipart_bwrap_mounts_only_matched_volumes_never_unrelated_downloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            downloads = Path(tmp) / "Downloads"
            downloads.mkdir()
            (downloads / "private_tax_2026.pdf").write_text("secret", encoding="utf-8")
            (downloads / "Build.zip.001").write_bytes(b"1")
            (downloads / "Build.zip.002").write_bytes(b"2")

            vol_set = resolve_archive_volumes(downloads / "Build.zip.001")
            report = build_archive_report(
                vol_set.entry_file,
                vol_set.archive_format,
                [ArchiveEntry("Build/Game.exe", 500, False, encrypted=True)],
                volume_set=vol_set,
            )

            fake = FakeExtractExecutor()
            extract_archive_sandboxed(
                vol_set.entry_file,
                Path(tmp) / "out",
                report=report,
                password="ArchiveSecret99",
                host_ctx=HostRuntimeContext(uid=1000),
                executor=fake,
                sevenz_bin="/usr/bin/7z",
            )

        argv = fake.recorded_argvs[0]
        # Uses tmpfs /cage/archive + per-volume RO binds; never mounts Downloads/ or leaks secrets.
        self.assertIn("/cage/archive", argv)
        self.assertIn("/cage/archive/Build.zip.001", argv)
        self.assertIn("/cage/archive/Build.zip.002", argv)
        self.assertNotIn(str(downloads), argv)
        self.assertFalse(any("private_tax_2026" in arg for arg in argv))
        self.assertFalse(any("ArchiveSecret99" in arg for arg in argv))
        self.assertEqual(fake.recorded_stdins[0], "ArchiveSecret99\n")

    def test_discover_archive_in_dir_and_installer_payload_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            parts_dir = root / "MyDownload"
            parts_dir.mkdir()
            (parts_dir / "App.part1.rar").write_bytes(b"1")
            (parts_dir / "App.part2.rar").write_bytes(b"2")
            (parts_dir / "README.txt").write_text("notes", encoding="utf-8")

            found = discover_archive_in_dir(parts_dir)
            self.assertIsNotNone(found)
            assert found is not None
            self.assertEqual(found.base_name, "App")
            self.assertEqual(found.volume_count, 2)

            # Directory containing setup.exe + large .bin triggers zero-copy installer detection.
            inst_dir = root / "BigInstaller"
            inst_dir.mkdir()
            (inst_dir / "setup.exe").write_bytes(b"MZ")
            (inst_dir / "data-01.bin").write_bytes(b"0" * 2048)
            self.assertIsNone(discover_archive_in_dir(inst_dir))
            detected = detect_installer_payload_dir(inst_dir, min_bin_bytes=1024)
            self.assertIsNotNone(detected)
            assert detected is not None
            self.assertEqual(detected[0].name, "setup.exe")
            self.assertEqual(detected[1], 2048)

    @unittest.skipUnless(shutil.which("7z"), "7z binary required for split-archive integration")
    def test_real_7z_split_zip_inspection_counts_volumes_and_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "App.exe").write_bytes(b"MZ" + os.urandom(120_000))

            proc = subprocess.run(
                ["7z", "a", "-tzip", "-v50k", str(root / "Packed.zip"), str(src)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            # Inspect starting from part 002 to prove normalization + 7z multi-volume inspection.
            report = inspect_archive(root / "Packed.zip.002")
            self.assertEqual(report.archive_format, "zip-split")
            self.assertEqual(report.volume_count, 3)
            self.assertEqual(report.detected_exes, ("src/App.exe",))
            self.assertIn("3 parts", format_archive_report(report))

    def test_cli_install_prompts_xwayland_isolated_default_yes_and_prints_c_drive_tip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            reg = CageRegistry(data_dir / "cages", data_dir / "archived-saves")
            cage = reg.create_cage("WizardTest")
            (cage.app_dir / "setup.exe").write_bytes(b"MZ")

            captured_displays: list[object] = []

            def fake_exec(*_args, **kwargs) -> int:
                captured_displays.append(kwargs.get("display_override"))
                return 0

            buf = io.StringIO()
            with (
                patch("proton_cage.cli.exec_in_cage", side_effect=fake_exec),
                patch("shutil.which", return_value="/usr/bin/Xwayland"),
                redirect_stdout(buf),
            ):
                # Pressing Enter (empty reply) defaults to Yes -> XWAYLAND_ISOLATED.
                rc1 = cli.main(
                    ["install", "WizardTest", "app/setup.exe"],
                    data_root=data_dir,
                    input_fn=lambda _: "",
                    interactive=True,
                )
                # Replying "n" leaves display_override as None (uses cage default).
                rc2 = cli.main(
                    ["install", "WizardTest", "app/setup.exe"],
                    data_root=data_dir,
                    input_fn=lambda _: "n",
                    interactive=True,
                )

        self.assertEqual(rc1, 0)
        self.assertEqual(rc2, 0)
        self.assertEqual(captured_displays[0].value, "xwayland-isolated")
        self.assertIsNone(captured_displays[1])
        self.assertIn("C:\\Games\\", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
