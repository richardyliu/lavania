#!/usr/bin/env bash
# Build, assemble, and code-sign dist/Lavania.app on Apple Silicon macOS
# using Apple Command Line Tools (SwiftPM, codesign, iconutil — zero Xcode).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

SKIP_PYTHON_BUNDLE=false
SKIP_HELPERS=false
ARCH="$(uname -m)"
APP_BUNDLE="${REPO_ROOT}/dist/Lavania.app"

usage() {
  cat <<'EOF'
Usage: build_app.sh [OPTIONS]

Builds desktop/LavaniaApp via Swift Package Manager, compiles native helpers,
generates AppIcon.icns, assembles dist/Lavania.app, and signs the bundle
inside-out.

Options:
  --skip-python-bundle   Fast dev mode: skip PyInstaller runtime while still
                         compiling the 5 Swift helpers and SwiftUI desktop app
  --skip-helpers         Skip compiling Swift helpers (uses existing build/helpers/ if present)
  --arch <arch>          Target architecture: arm64 (default on Apple Silicon) or x86_64
  --out <path>           Output .app bundle path (default: dist/Lavania.app)
  -h, --help             Show this help message

Environment:
  LAVANIA_CODESIGN_IDENTITY
      Optional Developer ID Application signing identity. When unset, signs
      ad-hoc with `codesign --force --sign -`. When set, signs inside-out with
      Hardened Runtime (`--options runtime --timestamp`) and Lavania.entitlements.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-python-bundle)
      SKIP_PYTHON_BUNDLE=true
      shift
      ;;
    --skip-helpers)
      SKIP_HELPERS=true
      shift
      ;;
    --arch)
      if [[ $# -lt 2 ]]; then
        echo "[build_app] --arch requires a value." >&2
        exit 1
      fi
      ARCH="$2"
      shift 2
      ;;
    --out)
      if [[ $# -lt 2 ]]; then
        echo "[build_app] --out requires a path." >&2
        exit 1
      fi
      APP_BUNDLE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[build_app] Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "[build_app] This script must be run on macOS." >&2
  exit 1
fi

for tool in swift codesign ditto plutil; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "[build_app] Required macOS tool not found: ${tool}" >&2
    exit 1
  fi
done

read_project_version() {
  local pyproject="${REPO_ROOT}/pyproject.toml"
  if [[ ! -f "${pyproject}" ]]; then
    echo "[build_app] Missing pyproject.toml at ${pyproject}" >&2
    exit 1
  fi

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
echo "[build_app] Building Lavania Desktop v${VERSION} (${ARCH})..."

# 1. Build native Swift helpers and optional standalone Python runtime.
if [[ "${SKIP_HELPERS}" == false && "${SKIP_PYTHON_BUNDLE}" == true ]]; then
  bash "${SCRIPT_DIR}/build_python_bundle.sh" --helpers-only --arch "${ARCH}"
elif [[ "${SKIP_HELPERS}" == false && "${SKIP_PYTHON_BUNDLE}" == false ]]; then
  bash "${SCRIPT_DIR}/build_python_bundle.sh" --arch "${ARCH}"
elif [[ "${SKIP_HELPERS}" == true && "${SKIP_PYTHON_BUNDLE}" == false ]]; then
  if [[ ! -d "${REPO_ROOT}/build/python-bundle/runtime" ]]; then
    echo "[build_app] --skip-helpers set without an existing Python bundle; running PyInstaller..."
    mkdir -p "${REPO_ROOT}/build/python-bundle"
    (
      cd "${REPO_ROOT}"
      uv run --with pyinstaller pyinstaller --noconfirm \
        --workpath "${REPO_ROOT}/build/python-bundle/.work" \
        --distpath "${REPO_ROOT}/build/python-bundle/.dist" \
        "${REPO_ROOT}/lavania.spec"
    )
    rm -rf "${REPO_ROOT}/build/python-bundle/runtime"
    mkdir -p "${REPO_ROOT}/build/python-bundle/runtime"
    ditto "${REPO_ROOT}/build/python-bundle/.dist/lavania" "${REPO_ROOT}/build/python-bundle/runtime"
    if [[ -x "${REPO_ROOT}/build/python-bundle/runtime/Lavania Backend" && ! -e "${REPO_ROOT}/build/python-bundle/runtime/lavania" ]]; then
      ln -s "Lavania Backend" "${REPO_ROOT}/build/python-bundle/runtime/lavania"
    fi
  fi
fi

# 2. Compile the native SwiftUI macOS application via SwiftPM.
DESKTOP_DIR="${REPO_ROOT}/desktop/LavaniaApp"
if [[ ! -f "${DESKTOP_DIR}/Package.swift" ]]; then
  echo "[build_app] Missing Swift package manifest: ${DESKTOP_DIR}/Package.swift" >&2
  exit 1
fi

echo "[build_app] Building SwiftUI app via swift build -c release..."
swift build -c release --package-path "${DESKTOP_DIR}"

SWIFT_BIN_DIR="$(swift build -c release --package-path "${DESKTOP_DIR}" --show-bin-path)"
APP_EXEC_SRC="${SWIFT_BIN_DIR}/LavaniaApp"
if [[ ! -x "${APP_EXEC_SRC}" && -x "${DESKTOP_DIR}/.build/release/LavaniaApp" ]]; then
  APP_EXEC_SRC="${DESKTOP_DIR}/.build/release/LavaniaApp"
fi
if [[ ! -x "${APP_EXEC_SRC}" ]]; then
  echo "[build_app] Compiled LavaniaApp executable not found in ${SWIFT_BIN_DIR}" >&2
  exit 1
fi

# 3. Generate AppIcon.icns.
ICON_OUT="${REPO_ROOT}/build/AppIcon.icns"
echo "[build_app] Generating AppIcon.icns..."
uv run python "${SCRIPT_DIR}/generate_icon.py" --out "${ICON_OUT}"

# 4. Assemble Lavania.app bundle layout.
echo "[build_app] Assembling bundle at ${APP_BUNDLE}..."
rm -rf "${APP_BUNDLE}"
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
HELPERS_DEST="${CONTENTS_DIR}/Helpers"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"
LICENSES_DIR="${RESOURCES_DIR}/licenses"

mkdir -p "${MACOS_DIR}" "${HELPERS_DEST}" "${RESOURCES_DIR}" "${LICENSES_DIR}"

# Main executable
cp "${APP_EXEC_SRC}" "${MACOS_DIR}/Lavania"
chmod 755 "${MACOS_DIR}/Lavania"

# Info.plist rendered from template
PLIST_TEMPLATE="${SCRIPT_DIR}/Info.plist.template"
PLIST_DEST="${CONTENTS_DIR}/Info.plist"
if [[ ! -f "${PLIST_TEMPLATE}" ]]; then
  echo "[build_app] Missing Info.plist template: ${PLIST_TEMPLATE}" >&2
  exit 1
fi
sed "s/__VERSION__/${VERSION}/g" "${PLIST_TEMPLATE}" > "${PLIST_DEST}"
plutil -lint "${PLIST_DEST}" >/dev/null

# Standard bundle marker
printf 'APPL????' > "${CONTENTS_DIR}/PkgInfo"

# Native Swift helpers
HELPERS=(
  "lavania-ax-watcher"
  "lavania-ax-helper"
  "lavania-vision-ocr"
  "lavania-url-handlers"
  "lavania-calendar-helper"
)
for helper in "${HELPERS[@]}"; do
  helper_src="${REPO_ROOT}/build/helpers/${helper}"
  if [[ -x "${helper_src}" ]]; then
    cp "${helper_src}" "${HELPERS_DEST}/${helper}"
    chmod 755 "${HELPERS_DEST}/${helper}"
  elif [[ "${SKIP_HELPERS}" == false ]]; then
    echo "[build_app] Missing compiled helper: ${helper_src}" >&2
    exit 1
  else
    echo "[build_app] Warning: helper not found and --skip-helpers was set: ${helper}" >&2
  fi
done

# App icon
cp "${ICON_OUT}" "${RESOURCES_DIR}/AppIcon.icns"

# Required legal and commercial compliance notices
for legal_file in LICENSE NOTICE THIRD_PARTY_NOTICES; do
  legal_src="${REPO_ROOT}/${legal_file}"
  if [[ ! -f "${legal_src}" ]]; then
    echo "[build_app] Missing required legal file: ${legal_src}" >&2
    exit 1
  fi
  cp "${legal_src}" "${LICENSES_DIR}/${legal_file}"
done

# Standalone PyInstaller runtime (when full bundle is enabled)
RUNTIME_SRC="${REPO_ROOT}/build/python-bundle/runtime"
RUNTIME_DEST="${RESOURCES_DIR}/runtime"
if [[ "${SKIP_PYTHON_BUNDLE}" == false && -d "${RUNTIME_SRC}" ]]; then
  echo "[build_app] Embedding standalone Python runtime into Contents/Resources/runtime/..."
  mkdir -p "${RUNTIME_DEST}"
  ditto "${RUNTIME_SRC}" "${RUNTIME_DEST}"
  if [[ -x "${RUNTIME_DEST}/Lavania Backend" && ! -e "${RUNTIME_DEST}/lavania" ]]; then
    ln -s "Lavania Backend" "${RUNTIME_DEST}/lavania"
  fi
fi

# 5. Inside-out code signing.
ENTITLEMENTS="${SCRIPT_DIR}/Lavania.entitlements"
CODESIGN_IDENTITY="${LAVANIA_CODESIGN_IDENTITY:-}"

sign_target() {
  local target="$1"
  local use_entitlements="${2:-false}"

  if [[ -n "${CODESIGN_IDENTITY}" ]]; then
    if [[ "${use_entitlements}" == true ]]; then
      codesign --force --options runtime --timestamp \
        --entitlements "${ENTITLEMENTS}" \
        --sign "${CODESIGN_IDENTITY}" \
        "${target}"
    else
      codesign --force --options runtime --timestamp \
        --sign "${CODESIGN_IDENTITY}" \
        "${target}"
    fi
  else
    codesign --force --sign - "${target}"
  fi
}

if [[ -n "${CODESIGN_IDENTITY}" ]]; then
  echo "[build_app] Signing bundle inside-out with Developer ID identity: ${CODESIGN_IDENTITY}"
  plutil -lint "${ENTITLEMENTS}" >/dev/null
else
  echo "[build_app] LAVANIA_CODESIGN_IDENTITY is unset; signing ad-hoc for local development."
fi

# 5a. Sign embedded Python runtime dylibs, shared objects, and Mach-O executables first.
if [[ -d "${RUNTIME_DEST}" ]]; then
  echo "[build_app] Signing embedded Python runtime binaries..."
  while IFS= read -r -d '' lib_path; do
    sign_target "${lib_path}" false
  done < <(find "${RUNTIME_DEST}" -type f \( -name "*.dylib" -o -name "*.so" \) -print0)

  while IFS= read -r -d '' bin_path; do
    if file -b "${bin_path}" | grep -q "Mach-O"; then
      sign_target "${bin_path}" true
    fi
  done < <(find "${RUNTIME_DEST}" -type f -perm -111 ! -name "*.dylib" ! -name "*.so" -print0)
fi

# 5b. Sign native Swift helpers.
for helper_bin in "${HELPERS_DEST}"/*; do
  if [[ -f "${helper_bin}" && ! -L "${helper_bin}" ]]; then
    sign_target "${helper_bin}" true
  fi
done

# 5c. Sign the top-level .app bundle.
sign_target "${APP_BUNDLE}" true

# 6. Verify signature integrity.
echo "[build_app] Verifying code signature..."
codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"
echo "[build_app] Built and verified ${APP_BUNDLE} (v${VERSION})"
