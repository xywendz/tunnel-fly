#!/usr/bin/env bash
# Build the install packages for one compiled tunnel-agent binary.
# Formats (see build/agentpkg): Linux -> .deb + .rpm + .tar.gz,
# Windows -> .zip, macOS -> .tar.gz.
#
# Usage:
#   bash build/package-agent.sh <os> <arch> <binary-path> [out-dir]
#   VERSION=v1.2.3 bash build/package-agent.sh linux amd64 dist/tunnel-agent-linux-amd64
#
# Output: <out-dir>/ (default: dist/packages)
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "$#" -lt 3 ]; then
  echo "Usage: $0 <os> <arch> <binary-path> [out-dir]" >&2
  exit 2
fi

os="$1"
arch="$2"
bin="$3"
OUT_DIR="${4:-${OUT_DIR:-dist/packages}}"
VERSION="${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}"

if [ ! -f "$bin" ]; then
  echo "ERROR: binary not found: $bin" >&2
  exit 1
fi

# Git Bash / MSYS: native go.exe needs Windows paths instead of /c/... paths.
win_path() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$1"
  else
    printf '%s\n' "$1"
  fi
}

bin_abs="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")"
mkdir -p "$OUT_DIR"
out_abs="$(cd "$OUT_DIR" && pwd)"

(
  cd build/agentpkg
  GOWORK=off CGO_ENABLED=0 go run . \
    -bin "$(win_path "$bin_abs")" \
    -os "$os" \
    -arch "$arch" \
    -version "$VERSION" \
    -out "$(win_path "$out_abs")"
)
