#!/usr/bin/env bash
# Full verification of tunnel-client: CLI module, desktop module, Wails3
# bindings, React frontend, CLI cross-builds and Windows GUI build.
set -euo pipefail
cd "$(dirname "$0")/.."

export GOWORK=off
export CGO_ENABLED=0

echo "[1/7] gofmt (informational)"
gofmt -l ./cmd ./internal ./desktop/*.go || true

echo "==> Generating build-time TLS certificate"
go run ./build/gencert

echo "[2/7] CLI module build / vet / test"
go build ./...
go vet ./...
go test ./...

echo "[3/7] desktop module build / vet / test"
# desktop/build/ios is a Wails3 template main package without main() on
# non-iOS hosts, so verify the desktop root package directly.
(cd desktop && go build . && go vet . && go test .)

echo "[4/7] generate Wails3 bindings"
(cd desktop && wails3 generate bindings)

echo "[5/7] frontend type-check and build"
(cd desktop/frontend && npm ci --no-audit --no-fund && npm run build)

echo "[6/7] CLI cross-builds + agent install packages"
(cd build/agentpkg && go vet ./... && go test ./...)
bash ./build/cli.sh

echo "[7/7] Windows desktop GUI cross-build"
probe="$(mktemp -d)/TunnelFly.exe"
(cd desktop && GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -H windowsgui -X tunnel-client/desktop/internal/selfupdate.Version=dev" -o "$probe" .)
rm -rf "$(dirname "$probe")"

echo "All checks passed (CLI + Wails3 desktop)"
