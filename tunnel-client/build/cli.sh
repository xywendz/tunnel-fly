#!/usr/bin/env bash
# Build all tunnel-client CLI daemons (pure Go, CGO_ENABLED=0).
# Outputs to tunnel-client/dist/, one binary per OS/arch.
set -euo pipefail
cd "$(dirname "$0")/.."

export GOWORK=off
export CGO_ENABLED=0
VERSION="${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}"

mkdir -p dist

echo "==> Generating build-time TLS certificate"
go run ./build/gencert

build() {
  local os="$1" arch="$2" pkg="$3" out="$4"
  echo "==> Building dist/$out ($os/$arch, $VERSION)"
  GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "-s -w" \
    -o "dist/$out" "./$pkg"
}

# Linux / Kylin controlled-end agent
build linux amd64   cmd/tunnel-agent    tunnel-agent-linux-amd64
build linux arm64   cmd/tunnel-agent    tunnel-agent-linux-arm64
build linux loong64 cmd/tunnel-agent    tunnel-agent-linux-loong64

# Linux / Kylin visitor daemon (TUN + gVisor netstack)
build linux amd64   cmd/tunnel-visitor  tunnel-visitor-linux-amd64
build linux arm64   cmd/tunnel-visitor  tunnel-visitor-linux-arm64
build linux loong64 cmd/tunnel-visitor  tunnel-visitor-linux-loong64

# Windows controlled-end agent and LocalSystem visitor service
build windows amd64 cmd/tunnel-agent     tunnel-agent-windows-amd64.exe
build windows amd64 cmd/tunnel-visitor-svc tunnel-visitor-svc-windows-amd64.exe

echo "==> CLI binaries built in dist/ (version $VERSION)"
