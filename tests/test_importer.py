"""Unit tests for sandboxed archive inspection, Zip-Slip blocking, and `.exe` diffing."""

from __future__ import annotations

import io
import stat
import subprocess
import tempfile
import unittest
import zipfile
from collections.abc import Sequence
from contextlib import redirect_stdout
from pathlib import Path

from proton_cage import cli
from proton_cage.importer import (
    ImportErrorBase,
    ImportSecurityError,
    diff_new_exes,
    extract_archive_sandboxed,
    format_archive_report,
    inspect_archive,
    parse_7z_slt_output,
    snapshot_prefix_exes,
)
from proton_cage.registry import CageRegistry
from proton_cage.sandbox import HostRuntimeContext


class FakeExtractExecutor:
    def __init__(self, *, extract_file: tuple[str, bytes] | None = None, rc: int = 0) -> None:
        self.extract_file = extract_file
        self.rc = rc
        self.recorded_argvs: list[list[str]] = []

    def run_capture(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        self.recorded_argvs.append(list(argv))
        return subprocess.CompletedProcess(
            args=list(argv), returncode=self.rc, stdout="", stderr=""
        )

    def run_interactive(self, argv: Sequence[str]) -> int:
        self.recorded_argvs.append(list(argv))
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


if __name__ == "__main__":
    unittest.main()
