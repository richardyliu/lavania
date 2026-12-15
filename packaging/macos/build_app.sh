#!/usr/bin/env bash
# Build, assemble, and code-sign dist/Lavania.app on Apple Silicon macOS
# using Cargo, Apple Command Line Tools (SwiftPM, codesign, iconutil — zero Xcode).
# Default runtime mode embeds the Native Rust Runtime (lavania-rs) with zero Python
# or PyInstaller dependency.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

RUNTIME_MODE="rust"
SKIP_RUST_BUILD=false
SKIP_HELPERS=false
ARCH="$(uname -m)"
APP_BUNDLE="${REPO_ROOT}/dist/Lavania.app"

usage() {
  cat <<'EOF'
Usage: build_app.sh [OPTIONS]

Builds the Native Rust Runtime (lavania-rs), compiles the 5 native Swift helpers,
builds desktop/LavaniaApp via Swift Package Manager, bundles model_assets and
legal notices, generates AppIcon.icns, assembles dist/Lavania.app, and signs
every Mach-O binary inside-out.

Options:
  --rust-runtime         Default mode: embed Native Rust Runtime (lavania-rs)
                         with zero Python / PyInstaller required
  --skip-rust-build      Reuse pre-built rust/target/release/lavania-rs instead
                         of invoking cargo build
  --python-bundle        Legacy mode: build and embed the PyInstaller Python runtime
  --skip-python-bundle   Compatibility alias for --rust-runtime (skips PyInstaller)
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
    --rust-runtime)
      RUNTIME_MODE="rust"
      shift
      ;;
    --skip-rust-build)
      SKIP_RUST_BUILD=true
      shift
      ;;
    --python-bundle)
      RUNTIME_MODE="python"
      shift
      ;;
    --skip-python-bundle)
      RUNTIME_MODE="rust"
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
    echo "[build_app] Could not parse project version from ${pyproject}" >&2
    exit 1
  fi
  printf '%s\n' "${parsed}"
}

resolve_cargo() {
  if command -v cargo >/dev/null 2>&1; then
    command -v cargo
    return
  fi
  if [[ -x "${HOME}/.cargo/bin/cargo" ]]; then
    printf '%s\n' "${HOME}/.cargo/bin/cargo"
    return
  fi
  echo "[build_app] cargo not found on PATH or in ~/.cargo/bin; install Rust toolchain to build lavania-rs." >&2
  exit 1
}

VERSION="$(read_project_version)"
echo "[build_app] Building Lavania Desktop v${VERSION} (${ARCH}, runtime=${RUNTIME_MODE})..."

# 1. Build runtime and native Swift helpers.
RUST_BIN_SRC="${REPO_ROOT}/rust/target/release/lavania-rs"
if [[ "${RUNTIME_MODE}" == "rust" ]]; then
  if [[ "${SKIP_RUST_BUILD}" == false ]]; then
    CARGO_BIN="$(resolve_cargo)"
    echo "[build_app] Building Native Rust Runtime (lavania-rs) via cargo build --release..."
    "${CARGO_BIN}" build --release --manifest-path "${REPO_ROOT}/rust/Cargo.toml" -p lavania-cli
  else
    echo "[build_app] --skip-rust-build set; reusing ${RUST_BIN_SRC}"
  fi

  if [[ ! -x "${RUST_BIN_SRC}" ]]; then
    echo "[build_app] Compiled Native Rust Runtime not found at ${RUST_BIN_SRC}" >&2
    echo "[build_app] Run without --skip-rust-build or compile with: cargo build --release --manifest-path rust/Cargo.toml -p lavania-cli" >&2
    exit 1
  fi

  if [[ "${SKIP_HELPERS}" == false ]]; then
    bash "${SCRIPT_DIR}/build_python_bundle.sh" --helpers-only --arch "${ARCH}"
  fi
else
  if [[ "${SKIP_HELPERS}" == false ]]; then
    bash "${SCRIPT_DIR}/build_python_bundle.sh" --arch "${ARCH}"
  elif [[ ! -d "${REPO_ROOT}/build/python-bundle/runtime" ]]; then
    echo "[build_app] --python-bundle and --skip-helpers set without an existing Python bundle; running PyInstaller..."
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

# 2. Compile the native SwiftUI macOS application via SwiftPM (zero xcodebuild).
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

# 3. Generate or reuse AppIcon.icns.
ICON_OUT="${REPO_ROOT}/build/AppIcon.icns"
if [[ -s "${ICON_OUT}" && "${ICON_OUT}" -nt "${SCRIPT_DIR}/generate_icon.py" ]]; then
  echo "[build_app] Using cached AppIcon.icns at ${ICON_OUT}"
elif command -v uv >/dev/null 2>&1; then
  echo "[build_app] Generating AppIcon.icns..."
  uv run python "${SCRIPT_DIR}/generate_icon.py" --out "${ICON_OUT}"
elif command -v python3 >/dev/null 2>&1 && python3 -c "import PIL" >/dev/null 2>&1; then
  echo "[build_app] Generating AppIcon.icns via python3..."
  python3 "${SCRIPT_DIR}/generate_icon.py" --out "${ICON_OUT}"
elif [[ -s "${ICON_OUT}" ]]; then
  echo "[build_app] Reusing existing AppIcon.icns at ${ICON_OUT}"
else
  echo "[build_app] Warning: Pillow/uv not available and no cached AppIcon.icns found; skipping icon generation." >&2
fi

# 4. Assemble Lavania.app bundle layout.
echo "[build_app] Assembling bundle at ${APP_BUNDLE}..."
rm -rf "${APP_BUNDLE}"
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
HELPERS_DEST="${CONTENTS_DIR}/Helpers"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"
LICENSES_DIR="${RESOURCES_DIR}/licenses"
MODEL_ASSETS_DEST="${RESOURCES_DIR}/model_assets"
RUNTIME_DEST="${RESOURCES_DIR}/runtime"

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

# Constellation 3D viewer static assets
MODEL_ASSETS_SRC="${REPO_ROOT}/resources/model_assets"
if [[ ! -d "${MODEL_ASSETS_SRC}" ]]; then
  echo "[build_app] Missing Constellation assets directory: ${MODEL_ASSETS_SRC}" >&2
  exit 1
fi
mkdir -p "${MODEL_ASSETS_DEST}"
ditto "${MODEL_ASSETS_SRC}" "${MODEL_ASSETS_DEST}"

# App icon
if [[ -f "${ICON_OUT}" ]]; then
  cp "${ICON_OUT}" "${RESOURCES_DIR}/AppIcon.icns"
fi

# Required legal and commercial compliance notices
for legal_file in LICENSE NOTICE THIRD_PARTY_NOTICES; do
  legal_src="${REPO_ROOT}/${legal_file}"
  if [[ ! -f "${legal_src}" ]]; then
    echo "[build_app] Missing required legal file: ${legal_src}" >&2
    exit 1
  fi
  cp "${legal_src}" "${LICENSES_DIR}/${legal_file}"
done

# Embedded runtime binary (Native Rust Runtime by default, or legacy PyInstaller bundle)
if [[ "${RUNTIME_MODE}" == "rust" ]]; then
  echo "[build_app] Embedding Native Rust Runtime into Contents/Resources/runtime/lavania-rs..."
  mkdir -p "${RUNTIME_DEST}"
  cp "${RUST_BIN_SRC}" "${RUNTIME_DEST}/lavania-rs"
  chmod 755 "${RUNTIME_DEST}/lavania-rs"
else
  RUNTIME_SRC="${REPO_ROOT}/build/python-bundle/runtime"
  if [[ ! -d "${RUNTIME_SRC}" ]]; then
    echo "[build_app] Missing legacy PyInstaller runtime directory: ${RUNTIME_SRC}" >&2
    exit 1
  fi
  echo "[build_app] Embedding legacy standalone Python runtime into Contents/Resources/runtime/..."
  mkdir -p "${RUNTIME_DEST}"
  ditto "${RUNTIME_SRC}" "${RUNTIME_DEST}"
  if [[ -x "${RUNTIME_DEST}/Lavania Backend" && ! -e "${RUNTIME_DEST}/lavania" ]]; then
    ln -s "Lavania Backend" "${RUNTIME_DEST}/lavania"
  fi
fi

# 5. Inside-out code signing of every Mach-O binary.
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

# 5a. Sign native Swift helpers.
for helper_bin in "${HELPERS_DEST}"/*; do
  if [[ -f "${helper_bin}" && ! -L "${helper_bin}" ]]; then
    sign_target "${helper_bin}" true
  fi
done

# 5b. Sign embedded runtime binaries (lavania-rs and/or legacy Python Mach-O libs & executables).
if [[ -d "${RUNTIME_DEST}" ]]; then
  echo "[build_app] Signing embedded runtime binaries..."
  while IFS= read -r -d '' lib_path; do
    sign_target "${lib_path}" false
  done < <(find "${RUNTIME_DEST}" -type f \( -name "*.dylib" -o -name "*.so" \) -print0)

  if [[ -f "${RUNTIME_DEST}/lavania-rs" && ! -L "${RUNTIME_DEST}/lavania-rs" ]]; then
    sign_target "${RUNTIME_DEST}/lavania-rs" true
  fi

  while IFS= read -r -d '' bin_path; do
    if [[ "${bin_path}" == "${RUNTIME_DEST}/lavania-rs" ]]; then
      continue
    fi
    if file -b "${bin_path}" | grep -q "Mach-O"; then
      sign_target "${bin_path}" true
    fi
  done < <(find "${RUNTIME_DEST}" -type f -perm -111 ! -name "*.dylib" ! -name "*.so" -print0)
fi

# 5c. Sign the main SwiftUI executable explicitly.
sign_target "${MACOS_DIR}/Lavania" true

# 5d. Sign the top-level .app bundle.
sign_target "${APP_BUNDLE}" true

# 6. Verify signature integrity.
echo "[build_app] Verifying code signature..."
codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"
echo "[build_app] Built and verified ${APP_BUNDLE} (v${VERSION}, runtime=${RUNTIME_MODE})"
