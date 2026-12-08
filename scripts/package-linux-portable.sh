#!/usr/bin/env bash
set -euo pipefail

# Package a self-contained portable Linux tar.gz from the Flutter Linux release bundle.
# Usage: scripts/package-linux-portable.sh [--bundle-dir PATH] [--output-dir PATH] [--version VER] [--arch ARCH]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUNDLE_DIR="${REPO_ROOT}/flutter/build/linux/x64/release/bundle"
OUTPUT_DIR="${REPO_ROOT}/dist"
VERSION=""
ARCH="$(uname -m)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bundle-dir)
      BUNDLE_DIR="$2"
      shift 2
      ;;
    --output-dir)
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --version)
      VERSION="$2"
      shift 2
      ;;
    --arch)
      ARCH="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--bundle-dir PATH] [--output-dir PATH] [--version VER] [--arch ARCH]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ -z "$VERSION" ]]; then
  VERSION="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "${REPO_ROOT}/Cargo.toml" | head -n 1)"
fi
VERSION="${VERSION:-1.5.4}"

if [[ ! -f "${BUNDLE_DIR}/rustdesk" ]]; then
  echo "Error: Flutter Linux binary not found at ${BUNDLE_DIR}/rustdesk" >&2
  exit 1
fi
if [[ ! -f "${BUNDLE_DIR}/lib/librustdesk.so" ]]; then
  echo "Error: librustdesk.so not found at ${BUNDLE_DIR}/lib/librustdesk.so" >&2
  exit 1
fi

STAGE_NAME="rustdesk-lan-${VERSION}-linux-${ARCH}"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT
STAGE_DIR="${WORK_DIR}/${STAGE_NAME}"

mkdir -p "${STAGE_DIR}" "${OUTPUT_DIR}"
cp -a "${BUNDLE_DIR}/." "${STAGE_DIR}/"

if command -v strip >/dev/null 2>&1; then
  strip --strip-unneeded "${STAGE_DIR}/lib/librustdesk.so" 2>/dev/null || true
  strip --strip-unneeded "${STAGE_DIR}/rustdesk" 2>/dev/null || true
fi

cat > "${STAGE_DIR}/run-rustdesk-lan.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -w "${SCRIPT_DIR}" ] || { [ -d "${SCRIPT_DIR}/config" ] && [ -w "${SCRIPT_DIR}/config" ]; }; then
  export RUSTDESK_LAN_PORTABLE_DIR="${SCRIPT_DIR}"
  export XDG_CONFIG_HOME="${SCRIPT_DIR}/config"
  export XDG_DATA_HOME="${SCRIPT_DIR}/config/data"
  mkdir -p "${XDG_CONFIG_HOME}" "${XDG_DATA_HOME}"
fi
export LD_LIBRARY_PATH="${SCRIPT_DIR}/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
exec "${SCRIPT_DIR}/rustdesk" "$@"
EOF
chmod +x "${STAGE_DIR}/run-rustdesk-lan.sh" "${STAGE_DIR}/rustdesk"

cat > "${STAGE_DIR}/README-PORTABLE.txt" <<EOF
RustDesk LAN Portable (${VERSION}, Linux ${ARCH})
==================================================

Quick Start:
  ./run-rustdesk-lan.sh
  (or directly: ./rustdesk)

Portable USB Config:
  Configuration and logs are stored inside ./config/ next to this executable
  when the directory is writable (falling back to standard user directories
  on read-only media). You can copy this folder onto a USB drive directly.

Network Ports (LAN-only, no external server required):
  - Direct connection: TCP 21118 (auto-fallbacks 21128-21168 if busy, configurable in Settings)
  - LAN peer discovery: UDP 21119 (broadcast)

Ensure your local firewall permits TCP 21118 (or your active port) and UDP 21119 on your LAN interface.
EOF

ARCHIVE_PATH="${OUTPUT_DIR}/${STAGE_NAME}-portable.tar.gz"
tar -C "${WORK_DIR}" -czf "${ARCHIVE_PATH}" "${STAGE_NAME}"

(
  cd "${OUTPUT_DIR}"
  sha256sum "$(basename "${ARCHIVE_PATH}")" > "$(basename "${ARCHIVE_PATH}").sha256"
)

echo "Created portable archive: ${ARCHIVE_PATH}"
ls -lh "${ARCHIVE_PATH}" "${ARCHIVE_PATH}.sha256"
