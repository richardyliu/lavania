#!/usr/bin/env bash
# Build native macOS Swift capture/OCR helpers and (optionally) the standalone
# PyInstaller Python runtime for Lavania.app.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

HELPERS_ONLY=false
FORCE_REBUILD=false
ARCH="$(uname -m)"

usage() {
  cat <<'EOF'
Usage: build_python_bundle.sh [OPTIONS]

Compiles the five native macOS Swift helpers into build/helpers/ and, unless
--helpers-only is passed, builds the standalone PyInstaller runtime into
build/python-bundle/runtime/.

Options:
  --helpers-only      Compile only the 5 native Swift helpers (skip PyInstaller)
  --force             Force recompilation of helpers even if up to date
  --arch <arch>       Target architecture: arm64 (default on Apple Silicon) or x86_64
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --helpers-only)
      HELPERS_ONLY=true
      shift
      ;;
    --force)
      FORCE_REBUILD=true
      shift
      ;;
    --arch)
      if [[ $# -lt 2 ]]; then
        echo "[build_python_bundle] --arch requires a value (arm64 or x86_64)." >&2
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
      echo "[build_python_bundle] Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "[build_python_bundle] This script must be run on macOS." >&2
  exit 1
fi

case "${ARCH}" in
  arm64|x86_64)
    TARGET="${ARCH}-apple-macos14.0"
    ;;
  *)
    echo "[build_python_bundle] Unsupported architecture: ${ARCH} (expected arm64 or x86_64)." >&2
    exit 1
    ;;
esac

if ! command -v swiftc >/dev/null 2>&1; then
  echo "[build_python_bundle] swiftc not found. Install Apple Command Line Tools: xcode-select --install" >&2
  exit 1
fi

HELPERS_DIR="${REPO_ROOT}/build/helpers"
BUNDLE_DIR="${REPO_ROOT}/build/python-bundle"
CACHE_DIR="${TMPDIR:-/tmp}/lavania-clang-module-cache"

mkdir -p "${HELPERS_DIR}" "${CACHE_DIR}"

HELPERS=(
  "lavania-ax-watcher"
  "lavania-ax-helper"
  "lavania-vision-ocr"
  "lavania-url-handlers"
  "lavania-calendar-helper"
)

echo "[build_python_bundle] Compiling ${#HELPERS[@]} native Swift helpers for ${TARGET}..."
for helper in "${HELPERS[@]}"; do
  src="${REPO_ROOT}/resources/${helper}.swift"
  out="${HELPERS_DIR}/${helper}"

  if [[ ! -f "${src}" ]]; then
    echo "[build_python_bundle] Missing helper source: ${src}" >&2
    exit 1
  fi

  if [[ "${FORCE_REBUILD}" == false && -x "${out}" && "${out}" -nt "${src}" ]]; then
    echo "[build_python_bundle] Up to date: ${helper}"
    continue
  fi

  echo "[build_python_bundle] Compiling ${helper} -> ${out}"
  if [[ "${helper}" == "lavania-calendar-helper" ]]; then
    CLANG_MODULE_CACHE_PATH="${CACHE_DIR}" swiftc \
      "${src}" \
      -o "${out}" \
      -O \
      -target "${TARGET}" \
      -swift-version 5 \
      -framework EventKit \
      -framework Foundation
  else
    CLANG_MODULE_CACHE_PATH="${CACHE_DIR}" swiftc \
      "${src}" \
      -o "${out}" \
      -O \
      -target "${TARGET}" \
      -swift-version 5
  fi
  chmod 755 "${out}"
done

echo "[build_python_bundle] Verifying compiled helper architectures..."
for helper in "${HELPERS[@]}"; do
  out="${HELPERS_DIR}/${helper}"
  if [[ ! -x "${out}" ]]; then
    echo "[build_python_bundle] Expected executable missing: ${out}" >&2
    exit 1
  fi
  detected_arch="$(lipo -archs "${out}" 2>/dev/null || true)"
  if [[ "${detected_arch}" != *"${ARCH}"* ]]; then
    echo "[build_python_bundle] Helper ${helper} has unexpected arch '${detected_arch}' (expected ${ARCH})." >&2
    exit 1
  fi
  echo "[build_python_bundle] Verified ${helper} (${detected_arch})"
done

if [[ "${HELPERS_ONLY}" == true ]]; then
  echo "[build_python_bundle] --helpers-only set; skipping PyInstaller runtime build."
  exit 0
fi

if ! command -v uv >/dev/null 2>&1; then
  echo "[build_python_bundle] uv not found on PATH; install uv to build the PyInstaller bundle." >&2
  exit 1
fi

SPEC_PATH="${REPO_ROOT}/lavania.spec"
if [[ ! -f "${SPEC_PATH}" ]]; then
  echo "[build_python_bundle] Missing PyInstaller spec: ${SPEC_PATH}" >&2
  exit 1
fi

mkdir -p "${BUNDLE_DIR}"
echo "[build_python_bundle] Building standalone Lavania Python runtime via PyInstaller..."
(
  cd "${REPO_ROOT}"
  uv run --with pyinstaller pyinstaller --noconfirm \
    --workpath "${BUNDLE_DIR}/.work" \
    --distpath "${BUNDLE_DIR}/.dist" \
    "${SPEC_PATH}"
)

PYI_COLLECT_DIR="${BUNDLE_DIR}/.dist/lavania"
RUNTIME_STAGE_DIR="${BUNDLE_DIR}/runtime"
if [[ ! -d "${PYI_COLLECT_DIR}" ]]; then
  echo "[build_python_bundle] Expected PyInstaller output directory not found: ${PYI_COLLECT_DIR}" >&2
  exit 1
fi

rm -rf "${RUNTIME_STAGE_DIR}"
mkdir -p "${RUNTIME_STAGE_DIR}"
ditto "${PYI_COLLECT_DIR}" "${RUNTIME_STAGE_DIR}"

if [[ -x "${RUNTIME_STAGE_DIR}/Lavania Backend" && ! -e "${RUNTIME_STAGE_DIR}/lavania" ]]; then
  ln -s "Lavania Backend" "${RUNTIME_STAGE_DIR}/lavania"
fi

echo "[build_python_bundle] Standalone runtime staged at ${RUNTIME_STAGE_DIR}"
