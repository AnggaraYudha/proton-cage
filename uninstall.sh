#!/usr/bin/env bash
set -euo pipefail

BIN_PATH="${HOME}/.local/bin/proton-cage"
DATA_DIR="${HOME}/.local/share/proton-cage"
APP_DIR="${DATA_DIR}/app"
RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/proton-cage"

echo "proton-cage uninstaller — paths managed by proton-cage:"
echo "  1. CLI wrapper:   ${BIN_PATH}"
echo "  2. App code:      ${APP_DIR}"
echo "  3. User data:     ${DATA_DIR} (config, cages, archived-saves, vault)"
echo "  4. Runtime dir:   ${RUNTIME_DIR}"
echo ""
echo "Choose uninstall mode:"
echo "  [1] Remove CLI only (keep all cages, saves, config, and vault)"
echo "  [2] Complete wipe (remove CLI, app code, runtime dir, and ALL data)"
echo "  [q] Cancel"
read -rp "Selection [1/2/q]: " choice

case "${choice}" in
    1)
        rm -f "${BIN_PATH}"
        rm -rf "${APP_DIR}"
        echo "Removed CLI wrapper and app code. User data preserved at ${DATA_DIR}."
        ;;
    2)
        if mountpoint -q "${RUNTIME_DIR}/vault" 2>/dev/null; then
            echo "Unmounting active vault at ${RUNTIME_DIR}/vault..."
            fusermount3 -u "${RUNTIME_DIR}/vault" || fusermount3 -uz "${RUNTIME_DIR}/vault"
        fi
        if command -v secret-tool >/dev/null 2>&1; then
            secret-tool clear service proton-cage account vault-master-key 2>/dev/null || true
        fi
        rm -f "${BIN_PATH}"
        rm -rf "${DATA_DIR}" "${RUNTIME_DIR}"
        echo "Completely removed proton-cage, managed directories, and keyring secret."
        ;;
    *)
        echo "Cancelled. Nothing was removed."
        ;;
esac
