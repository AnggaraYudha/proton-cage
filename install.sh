#!/usr/bin/env bash
set -euo pipefail

# Pure-stdlib installer: installs proton-cage into ~/.local without requiring pip or sudo.
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${HOME}/.local/bin"
DATA_DIR="${HOME}/.local/share/proton-cage"
APP_DIR="${DATA_DIR}/app"
BIN_PATH="${BIN_DIR}/proton-cage"

EDITABLE=false
case "${1:-}" in
    "")
        ;;
    --editable|-e)
        EDITABLE=true
        ;;
    --help|-h)
        echo "Usage: ./install.sh [--editable | -e]"
        echo ""
        echo "Options:"
        echo "  (default)       Copy proton-cage into ~/.local/share/proton-cage/app (safe to delete repo after)"
        echo "  --editable, -e  Symlink to this repo's src/ for development (keep repo in place)"
        exit 0
        ;;
    *)
        echo "Unknown option: $1 (try ./install.sh --help)" >&2
        exit 2
        ;;
esac

if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 is required (>= 3.12)." >&2
    exit 1
fi

mkdir -p "${BIN_DIR}" "${DATA_DIR}"
rm -rf "${APP_DIR}"

if [[ "${EDITABLE}" == true ]]; then
    ln -s "${REPO_DIR}/src" "${APP_DIR}"
    MODE_LABEL="editable symlink -> ${REPO_DIR}/src"
else
    mkdir -p "${APP_DIR}"
    cp -r "${REPO_DIR}/src/proton_cage" "${APP_DIR}/proton_cage"
    MODE_LABEL="copied -> ${APP_DIR}/proton_cage"
fi

cat > "${BIN_PATH}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export PYTHONPATH="${APP_DIR}\${PYTHONPATH:+:\${PYTHONPATH}}"
exec /usr/bin/python3 -m proton_cage.cli "\$@"
EOF
chmod +x "${BIN_PATH}"

echo "Installed proton-cage (${MODE_LABEL})"
echo "  Binary: ${BIN_PATH}"
echo "  Data:   ${DATA_DIR}"

if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
    echo ""
    echo "Note: ${BIN_DIR} is not currently in your PATH."
    echo "Add this line to ~/.bashrc or ~/.profile:"
    echo "  export PATH=\"\${HOME}/.local/bin:\${PATH}\""
fi

echo ""
echo "Checking optional system utilities:"
missing_apt=()
for cmd_pkg in "bwrap:bubblewrap" "gocryptfs:gocryptfs" "secret-tool:libsecret-tools" "7z:7zip" "gamescope:gamescope"; do
    cmd="${cmd_pkg%%:*}"
    pkg="${cmd_pkg##*:}"
    if command -v "${cmd}" >/dev/null 2>&1; then
        echo "  [OK]      ${cmd}"
    else
        echo "  [MISSING] ${cmd} (optional apt package: ${pkg})"
        missing_apt+=("${pkg}")
    fi
done

if [[ ${#missing_apt[@]} -gt 0 ]]; then
    echo ""
    echo "To install missing optional packages later:"
    echo "  sudo apt install ${missing_apt[*]}"
fi

echo ""
echo "Run 'proton-cage doctor' to verify your environment."
