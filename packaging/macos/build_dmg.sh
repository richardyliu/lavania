#!/usr/bin/env bash
# Package dist/Lavania.app into a compressed UDZO macOS DMG with an /Applications
# symlink, optional Developer ID signature, SHA256SUMS.txt, and RELEASES.json.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

APP_BUNDLE="${REPO_ROOT}/dist/Lavania.app"
OUT_DIR="${REPO_ROOT}/dist"
ARCH="arm64"

usage() {
  cat <<'EOF'
Usage: build_dmg.sh [OPTIONS]

Packages dist/Lavania.app into dist/Lavania-<version>-arm64.dmg, verifies the
image with hdiutil, and emits dist/SHA256SUMS.txt and dist/RELEASES.json.

Options:
  --app <path>       Path to built Lavania.app (default: dist/Lavania.app)
  --out-dir <path>   Output directory for DMG and manifests (default: dist)
  --arch <arch>      Architecture tag for artifact naming (default: arm64)
  -h, --help         Show this help message

Environment:
  LAVANIA_CODESIGN_IDENTITY
      Optional Developer ID Application identity used to sign the output DMG.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --app)
      if [[ $# -lt 2 ]]; then
        echo "[build_dmg] --app requires a path." >&2
        exit 1
      fi
      APP_BUNDLE="$2"
      shift 2
      ;;
    --out-dir)
      if [[ $# -lt 2 ]]; then
        echo "[build_dmg] --out-dir requires a path." >&2
        exit 1
      fi
      OUT_DIR="$2"
      shift 2
      ;;
    --arch)
      if [[ $# -lt 2 ]]; then
        echo "[build_dmg] --arch requires a value." >&2
        exit 1
      fi
      ARCH="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[build_dmg] Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "[build_dmg] This script must be run on macOS." >&2
  exit 1
fi

if [[ ! -d "${APP_BUNDLE}" ]]; then
  echo "[build_dmg] App bundle not found: ${APP_BUNDLE}" >&2
  echo "[build_dmg] Build it first with: bash packaging/macos/build_app.sh" >&2
  exit 1
fi

for tool in /usr/bin/hdiutil ditto shasum; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "[build_dmg] Required tool not found: ${tool}" >&2
    exit 1
  fi
done

read_project_version() {
  local pyproject="${REPO_ROOT}/pyproject.toml"
  if command -v uv >/dev/null 2>&1; then
    uv run --no-project python -c '
import sys, tomllib
with open(sys.argv[1], "rb") as fh:
    print(tomllib.load(fh)["project"]["version"])
' "${pyproject}"
    return
  fi

  python3 -c '
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
match = re.search(r"^version\s*=\s*\"([^\"]+)\"", text, re.MULTILINE)
if not match:
    raise SystemExit("Could not parse version from pyproject.toml")
print(match.group(1))
' "${pyproject}"
}

VERSION="$(read_project_version)"
DMG_NAME="Lavania-${VERSION}-${ARCH}.dmg"
DMG_PATH="${OUT_DIR}/${DMG_NAME}"
mkdir -p "${OUT_DIR}"

STAGING_DIR="$(mktemp -d "${TMPDIR:-/tmp}/lavania-dmg-staging.XXXXXX")"
cleanup() {
  rm -rf "${STAGING_DIR}"
}
trap cleanup EXIT

echo "[build_dmg] Staging ${APP_BUNDLE} into temporary DMG directory..."
ditto "${APP_BUNDLE}" "${STAGING_DIR}/Lavania.app"
ln -s /Applications "${STAGING_DIR}/Applications"

echo "[build_dmg] Creating compressed UDZO disk image: ${DMG_PATH}"
rm -f "${DMG_PATH}"
/usr/bin/hdiutil create \
  -volname "Lavania ${VERSION}" \
  -srcfolder "${STAGING_DIR}" \
  -ov \
  -format UDZO \
  -imagekey zlib-level=9 \
  "${DMG_PATH}"

CODESIGN_IDENTITY="${LAVANIA_CODESIGN_IDENTITY:-}"
if [[ -n "${CODESIGN_IDENTITY}" ]]; then
  echo "[build_dmg] Signing DMG with identity: ${CODESIGN_IDENTITY}"
  codesign --force --timestamp --sign "${CODESIGN_IDENTITY}" "${DMG_PATH}"
  codesign --verify --verbose=2 "${DMG_PATH}"
fi

echo "[build_dmg] Verifying disk image integrity..."
/usr/bin/hdiutil verify "${DMG_PATH}"

SHA256="$(shasum -a 256 "${DMG_PATH}" | awk '{print $1}')"
BYTES="$(stat -f%z "${DMG_PATH}")"
BUILT_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

CHECKSUM_FILE="${OUT_DIR}/SHA256SUMS.txt"
printf '%s  %s\n' "${SHA256}" "${DMG_NAME}" > "${CHECKSUM_FILE}"

RELEASES_JSON="${OUT_DIR}/RELEASES.json"
python3 - "${RELEASES_JSON}" "${VERSION}" "${ARCH}" "${DMG_NAME}" "${SHA256}" "${BYTES}" "${BUILT_AT}" <<'PY'
import json
import sys
from pathlib import Path

out_path, version, arch, filename, sha256, byte_count, built_at = sys.argv[1:8]
payload = {
    "name": "Lavania",
    "bundle_id": "io.lavania.desktop",
    "version": version,
    "arch": arch,
    "min_macos": "14.0",
    "filename": filename,
    "sha256": sha256,
    "bytes": int(byte_count),
    "built_at": built_at,
}
Path(out_path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
PY

echo "[build_dmg] Created ${DMG_PATH} (${BYTES} bytes)"
echo "[build_dmg] Wrote ${CHECKSUM_FILE} and ${RELEASES_JSON}"
