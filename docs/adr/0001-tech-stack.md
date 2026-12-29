# ADR 0001: Tech Stack & Architecture Boundaries

- **Status:** Accepted
- **Date:** 2026-12-29

## Context
`proton-cage` needs to orchestrate Linux namespaces (`bubblewrap`), optional encrypted FUSE mounts (`gocryptfs`), Ubuntu keyring integration, archive extraction, and existing native Steam Proton binaries on Ubuntu 26.04 with minimal footprint and maximum auditability.

## Decision
1. **Control Plane in Pure Python 3 Stdlib (`>= 3.12`), Data Plane in Native Linux Binaries:**
   - `proton-cage` spends milliseconds parsing CLI arguments, reading TOML configs (`tomllib`), and constructing `argv` lists, then blocks on `waitpid()` at ~0% CPU while native C/C++/Go tools (`bwrap`, `gocryptfs`, `Wine/Proton/DXVK`) perform all heavy I/O, encryption, sandboxing, and rendering.
   - Keeping runtime `dependencies = []` avoids `pip`/virtualenv requirements on Ubuntu (where `/usr/bin/python3` ships without `pip`), eliminates supply-chain risk, and makes every line trivially auditable.
2. **Dev-Only Tooling via `uv`, `ruff`, and `pytest`:**
   - Development linting, formatting, and CI use `uv` + `ruff` + `pytest`, while tests subclass `unittest.TestCase` so they also run offline with `python3 -m unittest`.
3. **No Docker Containerization:**
   - `proton-cage` mediates direct host kernel namespaces, GPU (`/dev/dri`), Wayland/PipeWire sockets, FUSE mounts, and native Steam Proton installations. Running inside Docker adds overhead and conflicts with host device/namespace isolation.
4. **Hexagonal (Ports & Adapters) Module Layout:**
   - Pure domain logic (spec builders, config parsing, policy evaluation) is separated from OS side effects so security invariants are verified deterministically via unit tests.

## Consequences
- **Positive:** Zero-bloat install (`./install.sh` works with stock `/usr/bin/python3`), memory-safe wrapper code, fast test suite, clean security auditability.
- **Negative:** Slight startup overhead (~15–25 ms vs. a compiled Rust/C++ binary) and reliance on system `apt` packages for optional features (`gocryptfs`, `libsecret-tools`, `7zip`).

## Revisit Triggers
- If `proton-cage` ever requires a rich terminal UI or complex concurrent daemon logic where Python stdlib becomes limiting.
