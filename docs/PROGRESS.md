# Development Progress

## CompletedSlices
- **Milestone 0:** Repo scaffolding (`pyproject.toml`, `AGENTS.md`, `docs/threat-model.md`, ADR 0001, `install.sh`/`uninstall.sh`, CI) + `proton-cage doctor` (8 unit tests).
- **Milestone 1 (Walking Skeleton):** `proton.py` (multi-library `libraryfolders.vdf` + Proton discovery), `sandbox.py` (pure fail-closed `bwrap` builder), `runner.py` (`probe` isolation self-test + ephemeral `test-run`), ADR 0002.

## ActiveSlice
- Milestone 1 live spike verified (`probe` 6/6, `Proton - Experimental` 11.0-100 + `fsync`); ready for Milestone 1 commit.

## NextSlice
- **Milestone 2:** Persistent cages (`c_<id>`), `cage.toml` config, `create`, `list`, `rename`, `config`, `run`, and transparent `remove` (with save archival vs. wipe).

## KnownIssues
- None yet.
