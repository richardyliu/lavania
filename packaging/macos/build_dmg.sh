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

for tool in /usr/bin/hdiutil ditto shasum plutil; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "[build_dmg] Required tool not found: ${tool}" >&2
    exit 1
  fi
done

read_plist_string() {
  local plist_path="$1"
  local key="$2"
  if [[ ! -f "${plist_path}" ]]; then
    return 1
  fi
  if plutil -extract "${key}" raw -o - "${plist_path}" 2>/dev/null; then
    return 0
  fi
  if [[ -x /usr/libexec/PlistBuddy ]]; then
    /usr/libexec/PlistBuddy -c "Print :${key}" "${plist_path}" 2>/dev/null && return 0
  fi
  return 1
}

read_bundle_version() {
  local plist="${APP_BUNDLE}/Contents/Info.plist"
  local plist_version
  plist_version="$(read_plist_string "${plist}" "CFBundleShortVersionString" || true)"
  if [[ -n "${plist_version}" ]]; then
    printf '%s\n' "${plist_version}"
    return
  fi

  local pyproject="${REPO_ROOT}/pyproject.toml"
  if [[ ! -f "${pyproject}" ]]; then
    echo "[build_dmg] Could not determine version from ${plist} or ${pyproject}" >&2
    exit 1
  fi

  local parsed
  parsed="$(awk '
    /^\[project\]/ { in_project = 1; next }
    /^\[/ { in_project = 0 }
    in_project && /^[[:space:]]*version[[:space:]]*=/ {
      line = $0
      sub(/^[^"]*"/, "", line)
      sub(/".*$/, "", line)
      print line
      exit
    }
  ' "${pyproject}")"

  if [[ -z "${parsed}" ]]; then
    echo "[build_dmg] Could not parse project version from ${pyproject}" >&2
    exit 1
  fi
  printf '%s\n' "${parsed}"
}

PLIST_PATH="${APP_BUNDLE}/Contents/Info.plist"
VERSION="$(read_bundle_version)"
BUNDLE_ID="$(read_plist_string "${PLIST_PATH}" "CFBundleIdentifier" || printf 'io.lavania.desktop')"
MIN_MACOS="$(read_plist_string "${PLIST_PATH}" "LSMinimumSystemVersion" || printf '14.0')"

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
cat > "${RELEASES_JSON}" <<EOF
{
  "name": "Lavania",
  "bundle_id": "${BUNDLE_ID}",
  "version": "${VERSION}",
  "arch": "${ARCH}",
  "min_macos": "${MIN_MACOS}",
  "filename": "${DMG_NAME}",
  "sha256": "${SHA256}",
  "bytes": ${BYTES},
  "built_at": "${BUILT_AT}"
}
EOF

echo "[build_dmg] Created ${DMG_PATH} (${BYTES} bytes)"
echo "[build_dmg] Wrote ${CHECKSUM_FILE} and ${RELEASES_JSON}"
