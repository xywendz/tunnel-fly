#!/usr/bin/env bash
# One-click cross-compilation for the controlled-end agent (cmd/tunnel-agent).
# Pure Go (CGO_ENABLED=0): no cross toolchain or libc is required, any host OS
# (Linux / macOS / Windows Git Bash) can produce binaries for every target.
#
# For every built target an install package is generated as well (see
# build/agentpkg): Linux -> .deb + .rpm + .tar.gz (config files + systemd
# unit + maintainer scripts), Windows -> .zip, macOS -> .tar.gz.
#
# Usage:
#   bash build/agent.sh                       # build all default targets
#   bash build/agent.sh linux/amd64           # build only the listed targets
#   bash build/agent.sh linux/amd64 windows/amd64
#   VERSION=v1.2.3 bash build/agent.sh        # inject version into the binary
#   OUT_DIR=/tmp/out bash build/agent.sh      # custom output directory
#   NO_PACKAGE=1 bash build/agent.sh          # skip install packages
#
# Output: <OUT_DIR>/tunnel-agent-<os>-<arch>[.exe] (default OUT_DIR=dist)
#         <OUT_DIR>/packages/ (install packages for every built target)
set -euo pipefail
cd "$(dirname "$0")/.."

export GOWORK=off
export CGO_ENABLED=0
VERSION="${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}"
export VERSION
OUT_DIR="${OUT_DIR:-dist}"
PKG="./cmd/tunnel-agent"
PACKAGES_DIR="$OUT_DIR/packages"

# Targets built when no os/arch arguments are given:
#   linux/amd64   x86_64 servers / PCs
#   linux/arm64   ARM64 servers (Kunpeng / Phytium / Ampere)
#   linux/loong64 Loongson (龙芯) / Kylin
#   linux/386     32-bit x86
#   windows/amd64 / windows/arm64  Windows CLI
#   darwin/amd64 / darwin/arm64    macOS (Intel / Apple Silicon)
DEFAULT_TARGETS=(
  linux/amd64
  linux/arm64
  linux/loong64
  linux/386
  windows/amd64
  windows/arm64
  darwin/amd64
  darwin/arm64
)

usage() {
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  usage
  exit 0
fi

targets=("$@")
if [ "${#targets[@]}" -eq 0 ]; then
  targets=("${DEFAULT_TARGETS[@]}")
fi

echo "==> Generating build-time TLS certificate"
go run ./build/gencert

mkdir -p "$OUT_DIR"

build_one() {
  local target="$1"
  local os="${target%%/*}"
  local arch="${target#*/}"
  if [ "$os" = "$target" ] || [ -z "$arch" ] || [ -z "$os" ]; then
    echo "ERROR: invalid target '$target' (expected os/arch, e.g. linux/amd64)" >&2
    exit 1
  fi
  local ext=""
  if [ "$os" = "windows" ]; then
    ext=".exe"
  fi
  local out="tunnel-agent-${os}-${arch}${ext}"
  echo "==> Building $OUT_DIR/$out ($target, $VERSION)"
  GOOS="$os" GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -X tunnel-client/internal/agent.agentVersion=${VERSION}" \
    -o "$OUT_DIR/$out" "$PKG"
}

for target in "${targets[@]}"; do
  build_one "$target"
done

echo "==> Agent binaries built in $OUT_DIR/ (version $VERSION)"
for target in "${targets[@]}"; do
  local_os="${target%%/*}"
  local_arch="${target#*/}"
  ext=""
  if [ "$local_os" = "windows" ]; then ext=".exe"; fi
  out="$OUT_DIR/tunnel-agent-${local_os}-${local_arch}${ext}"
  if [ -f "$out" ]; then
    printf '    %s\n' "$out"
  fi
done

if [ "${NO_PACKAGE:-0}" = "1" ]; then
  echo "==> Skipping install packages (NO_PACKAGE=1)"
  exit 0
fi

for target in "${targets[@]}"; do
  local_os="${target%%/*}"
  local_arch="${target#*/}"
  ext=""
  if [ "$local_os" = "windows" ]; then ext=".exe"; fi
  out="$OUT_DIR/tunnel-agent-${local_os}-${local_arch}${ext}"
  bash build/package-agent.sh "$local_os" "$local_arch" "$out" "$PACKAGES_DIR"
done

echo "==> Install packages built in $PACKAGES_DIR/ (version $VERSION)"
for f in "$PACKAGES_DIR"/*; do
  if [ -f "$f" ]; then
    printf '    %s\n' "$f"
  fi
done
