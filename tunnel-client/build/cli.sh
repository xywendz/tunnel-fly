#!/usr/bin/env bash
# Build all tunnel-client CLI daemons (pure Go, CGO_ENABLED=0).
# Outputs to tunnel-client/dist/, one binary per OS/arch; install packages for
# the built agents go to tunnel-client/dist/packages/ (see build/agentpkg).
set -euo pipefail
cd "$(dirname "$0")/.."

export GOWORK=off
export CGO_ENABLED=0
VERSION="${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}"
export VERSION

mkdir -p dist

echo "==> Generating build-time TLS certificate"
go run ./build/gencert

build() {
  local os="$1" arch="$2" pkg="$3" out="$4" extra="${5:-}"
  echo "==> Building dist/$out ($os/$arch, $VERSION)"
  GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "-s -w $extra" \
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
# The privileged service reports its build version over IPC so the GUI can
# detect a service binary left over from an older install.
build windows amd64 cmd/tunnel-visitor-svc tunnel-visitor-svc-windows-amd64.exe "-X main.serviceVersion=$VERSION"

# Agent install packages (Linux: deb + rpm + tar.gz, Windows: zip)
if [ "${NO_PACKAGE:-0}" != "1" ]; then
  bash build/package-agent.sh linux amd64 dist/tunnel-agent-linux-amd64
  bash build/package-agent.sh linux arm64 dist/tunnel-agent-linux-arm64
  bash build/package-agent.sh linux loong64 dist/tunnel-agent-linux-loong64
  bash build/package-agent.sh windows amd64 dist/tunnel-agent-windows-amd64.exe
fi

# WinTUN's DLL is loaded from the service executable's directory (or System32),
# so it must be shipped side-by-side with tunnel-visitor-svc*.exe. Skip copying
# when the content is unchanged: Windows locks a mapped wintun.dll while the
# service is running, so a redundant copy would fail with "file in use".
if [ -f internal/visitor/wintun/wintun-amd64.dll ]; then
  if ! cmp -s internal/visitor/wintun/wintun-amd64.dll dist/wintun.dll; then
    cp -f internal/visitor/wintun/wintun-amd64.dll dist/wintun.dll || {
      echo "ERROR: cannot replace dist/wintun.dll (in use by another process). Stop TunnelFlyVisitor service first (sc.exe stop TunnelFlyVisitor)." >&2
      exit 1
    }
  fi
else
  echo "ERROR: missing internal/visitor/wintun/wintun-amd64.dll" >&2
  exit 1
fi

echo "==> CLI binaries built in dist/ (version $VERSION)"
