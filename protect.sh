#!/bin/bash
# Optional obfuscated build for client-side binaries.
#
# This is NOT the server release path (use `make build` / Dockerfile).
# Garble version is pinned; caches are never wiped; the build fails loudly
# instead of silently falling back to an unobfuscated binary.
#
# Usage: ./protect.sh [app-name] [package] [output-dir]
set -euo pipefail

APP_NAME="${1:-licensing-server}"
PACKAGE="${2:-./cmd}"
OUTPUT_DIR="${3:-./build}"
GARBLE_VERSION="${GARBLE_VERSION:-v0.14.2}"

command -v go >/dev/null || { echo "go is required" >&2; exit 1; }
if ! command -v garble >/dev/null; then
  echo "Installing garble ${GARBLE_VERSION}..."
  go install "mvdan.cc/garble@${GARBLE_VERSION}"
  export PATH="$(go env GOPATH)/bin:${PATH}"
fi

mkdir -p "$OUTPUT_DIR"
export CGO_ENABLED=0
garble -tiny -seed=random build \
  -trimpath -buildvcs=false \
  -ldflags="-s -w -buildid=" \
  -o "$OUTPUT_DIR/$APP_NAME" \
  "$PACKAGE"

chmod 555 "$OUTPUT_DIR/$APP_NAME"
if command -v sha256sum >/dev/null; then
  sha256sum "$OUTPUT_DIR/$APP_NAME" > "$OUTPUT_DIR/$APP_NAME.sha256"
  cat "$OUTPUT_DIR/$APP_NAME.sha256"
fi
echo "Obfuscated binary: $OUTPUT_DIR/$APP_NAME (verify it runs before shipping)"
