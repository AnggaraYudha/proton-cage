# AGENTS.md — Engineering & Collaboration Rules

## Project Summary
`proton-cage` is a pure-stdlib Python 3 CLI for Ubuntu (Wayland) that executes third-party Windows executables via an existing native Steam Proton installation inside a strict `bubblewrap` (`bwrap`) sandbox, with optional `gocryptfs` vault isolation.

## Development Workflow
- **Vertical Slices (Walking Skeleton -> Incremental Growth):** Every milestone must produce a small, fully wired, runnable, and tested increment. Never write dead/unwired functions intended for future milestones.
- **Role Split:** The agent implements each slice; the user reviews, learns the SWE concepts/jargon, and executes all `git add` / `git commit` / `git push` commands using Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`, `ci:`).
- **Communication Style:** Start directly with actions or answers. Drop pleasantries, affirmations, and filler. Keep technical explanations clear and thorough (do NOT compress into caveman-speak) and include meaningful SWE jargon debriefs when entering a new SDLC phase or pattern.
- **Cross-Thread State:** Update `docs/PROGRESS.md` (<= 50 lines) after every milestone. Record major architectural decisions in `docs/adr/`.

## Architecture & Security Invariants
- **Hexagonal (Ports & Adapters):** Keep pure domain logic (data models, config serialization, command builders, policy checks) decoupled from OS side effects (`subprocess`, filesystem mounts, keyring). All domain logic must be unit-testable with fakes/mocks.
- **Zero Runtime Dependencies:** `pyproject.toml` `dependencies` must stay empty (`[]`). Dev-only tools (`pytest`, `ruff`) belong in `[dependency-groups] dev`.
- **Subprocess Safety:** Never pass `shell=True`. Always construct explicit `list[str]` argv arrays.
- **Secret Hygiene:** Never pass passphrases or keys via CLI arguments (visible in `ps`). Always pipe secrets via stdin or file descriptors.
- **Fail Closed:** Reject path traversal (`..`), block `/home` from every `bwrap` spec, and ensure encrypted mounts unmount in `try/finally` + signal handlers.
- **Commenting Rule:** Self-documenting names, strict type hints, concise public docstrings. Inline comments only explain *why* (invariants, kernel/Proton quirks, workarounds), never *what*.

## Commands
- Unit tests (stdlib, works offline): `PYTHONPATH=src python3 -m unittest discover -s tests -v`
- Unit tests (`uv`): `uv run pytest -q --tb=short --no-header`
- Lint: `uv run ruff check --quiet`
- Format check: `uv run ruff format --check --quiet`

## Read-Deny Boundaries (Do Not Read)
- `uv.lock`, `.venv/`, `.git/`, `__pycache__/`, `.pytest_cache/`, `.ruff_cache/`
