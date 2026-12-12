#!/usr/bin/env bash
# Submit a signed Lavania macOS DMG to Apple's notarization service, staple
# the notarization ticket, and verify Gatekeeper assessment via spctl.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

DMG_PATH=""

usage() {
  cat <<'EOF'
Usage: notarize.sh [OPTIONS] [path/to/Lavania-<version>-arm64.dmg]

Submits the signed DMG to Apple's notarization service via `xcrun notarytool
submit --wait`, staples the ticket via `xcrun stapler staple`, and validates
Gatekeeper acceptance via `spctl --assess -vv`.

If no DMG path is supplied, defaults to dist/Lavania-<version>-arm64.dmg
(using the version from pyproject.toml).

Required credentials (choose one method):
  Option 1 (recommended — macOS Keychain profile):
    NOTARYTOOL_KEYCHAIN_PROFILE   Profile created via `xcrun notarytool store-credentials`

  Option 2 (explicit Apple ID credentials):
    APPLE_ID                      Apple Developer account email
    APPLE_TEAM_ID                 10-character Apple Developer Team ID
    APPLE_APP_SPECIFIC_PASSWORD   App-specific password from appleid.apple.com

Options:
  -h, --help                      Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "[notarize] Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
    *)
      if [[ -n "${DMG_PATH}" ]]; then
        echo "[notarize] Unexpected extra argument: $1" >&2
        usage >&2
        exit 1
      fi
      DMG_PATH="$1"
      shift
      ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "[notarize] This script must be run on macOS." >&2
  exit 1
fi

for tool in xcrun spctl; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "[notarize] Required macOS tool not found: ${tool}" >&2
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

if [[ -z "${DMG_PATH}" ]]; then
  VERSION="$(read_project_version)"
  DMG_PATH="${REPO_ROOT}/dist/Lavania-${VERSION}-arm64.dmg"
fi

AUTH_ARGS=()
if [[ -n "${NOTARYTOOL_KEYCHAIN_PROFILE:-}" ]]; then
  AUTH_ARGS=(--keychain-profile "${NOTARYTOOL_KEYCHAIN_PROFILE}")
elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_TEAM_ID:-}" && -n "${APPLE_APP_SPECIFIC_PASSWORD:-}" ]]; then
  AUTH_ARGS=(
    --apple-id "${APPLE_ID}"
    --team-id "${APPLE_TEAM_ID}"
    --password "${APPLE_APP_SPECIFIC_PASSWORD}"
  )
else
  cat >&2 <<'EOF'
[notarize] Missing Apple notarization credentials.

Set ONE of the following before running packaging/macos/notarize.sh:

  1. Keychain profile (recommended):
       export NOTARYTOOL_KEYCHAIN_PROFILE="lavania-notary"
     (Create once via:
       xcrun notarytool store-credentials "lavania-notary" \
         --apple-id "developer@example.com" \
         --team-id "TEAMID1234" \
         --password "<app-specific-password>")

  2. Explicit environment variables:
       export APPLE_ID="developer@example.com"
       export APPLE_TEAM_ID="TEAMID1234"
       export APPLE_APP_SPECIFIC_PASSWORD="<app-specific-password>"
EOF
  exit 1
fi

if [[ ! -f "${DMG_PATH}" ]]; then
  echo "[notarize] DMG not found: ${DMG_PATH}" >&2
  echo "[notarize] Build it first with: bash packaging/macos/build_app.sh && bash packaging/macos/build_dmg.sh" >&2
  exit 1
fi

echo "[notarize] Submitting ${DMG_PATH} to Apple notarization service..."
xcrun notarytool submit "${DMG_PATH}" "${AUTH_ARGS[@]}" --wait

echo "[notarize] Stapling notarization ticket to ${DMG_PATH}..."
xcrun stapler staple "${DMG_PATH}"
xcrun stapler validate "${DMG_PATH}"

echo "[notarize] Running Gatekeeper assessment..."
spctl --assess -vv --type open --context context:primary-signature "${DMG_PATH}"

echo "[notarize] Notarization, stapling, and Gatekeeper assessment succeeded for ${DMG_PATH}"
