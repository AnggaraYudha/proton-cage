# Development Progress

## CompletedSlices
- **Milestone 0:** Repo scaffolding (`pyproject.toml`, `AGENTS.md`, `docs/threat-model.md`, ADR 0001, `install.sh`/`uninstall.sh`, CI) + `proton-cage doctor` (8 unit tests).
- **Milestone 1 (Walking Skeleton):** `proton.py` (multi-library `libraryfolders.vdf` + Proton discovery), `sandbox.py` (pure fail-closed `bwrap` builder + tmpfs `/cage/proton` overlay), `runner.py` (`probe` + `test-run`), ADR 0002 Accepted.
- **Milestone 2 (Cage Lifecycle):** `config.py` (atomic TOML persistence), `registry.py` (opaque `c_<id>` cages, alias rename, save detection, transparent removal with save archival), `run_cage`, and CLI `create`/`list`/`rename`/`config`/`run`/`remove`.

## ActiveSlice
- Ready for Milestone 2 user verification + commit.

## NextSlice
- **Milestone 3:** Sandboxed archive import (`.zip`/`.7z`/`.rar` with Zip-Slip inspection + `bwrap` extraction), read-only installer mounting (`install --mount-ro`), arbitrary `exec`, and newly installed `.exe` diffing.

## KnownIssues
- None yet.
