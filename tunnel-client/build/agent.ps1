# One-click cross-compilation for the controlled-end agent (cmd/tunnel-agent).
# Pure Go (CGO_ENABLED=0): no cross toolchain or libc is required.
# For every built target an install package is generated as well (see
# build/agentpkg): Linux -> .deb + .rpm + .tar.gz (config files + systemd
# unit + maintainer scripts), Windows -> .zip, macOS -> .tar.gz.
# NOTE: keep this script ASCII-only. Windows PowerShell 5.1 decodes BOM-less
# UTF-8 .ps1 files as ANSI, which corrupts non-ASCII text and breaks parsing.
#
# Usage:
#   .\build\agent.ps1                                  # build all default targets
#   .\build\agent.ps1 -Targets linux/amd64             # build selected target(s)
#   .\build\agent.ps1 -Targets linux/amd64,windows/amd64
#   $env:VERSION="v1.2.3"; .\build\agent.ps1           # inject version
#   .\build\agent.ps1 -OutDir out                      # custom output directory
#   .\build\agent.ps1 -NoPackage                       # skip install packages
#
# Output: <OutDir>\tunnel-agent-<os>-<arch>[.exe] (default OutDir=dist)
#         <OutDir>\packages\ (install packages for every built target)
param(
    [string[]]$Targets = @(),
    [string]$OutDir = "",
    [switch]$NoPackage
)
$ErrorActionPreference = "Stop"
$root = Join-Path (Join-Path $PSScriptRoot "..") "."
Set-Location (Resolve-Path $root)

$env:GOWORK = "off"
$env:CGO_ENABLED = "0"

$version = $env:VERSION
if (-not $version) {
    try { $version = (git describe --tags --always 2>$null).Trim() } catch { $version = "" }
}
if (-not $version) { $version = "dev" }
if (-not $OutDir) { $OutDir = "dist" }

$defaultTargets = @(
    "linux/amd64", "linux/arm64", "linux/loong64", "linux/386",
    "windows/amd64", "windows/arm64", "darwin/amd64", "darwin/arm64"
)
if ($Targets.Count -eq 0) { $Targets = $defaultTargets }

# Accept both "-Targets a,b" (single string when invoked via -File) and an array.
$normalized = @()
foreach ($t in $Targets) {
    foreach ($p in ($t -split '[,\s]+')) {
        if ($p) { $normalized += $p }
    }
}
$Targets = $normalized

Write-Host "==> Generating build-time TLS certificate"
# gencert is a host tool: drop any caller-supplied cross-compile GOOS/GOARCH so
# "go run" produces a native Windows .exe instead of a foreign binary.
if (Test-Path Env:GOOS) { Remove-Item Env:GOOS }
if (Test-Path Env:GOARCH) { Remove-Item Env:GOARCH }
go run ./build/gencert
if ($LASTEXITCODE -ne 0) { throw "gencert failed" }

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

foreach ($target in $Targets) {
    $parts = $target.Split("/")
    if ($parts.Count -ne 2 -or -not $parts[0] -or -not $parts[1]) {
        throw "invalid target '$target' (expected os/arch, e.g. linux/amd64)"
    }
    $osName = $parts[0]
    $arch = $parts[1]
    $ext = ""
    if ($osName -eq "windows") { $ext = ".exe" }
    $out = Join-Path $OutDir ("tunnel-agent-{0}-{1}{2}" -f $osName, $arch, $ext)
    Write-Host "==> Building $out ($target, $version)"
    $env:GOOS = $osName
    $env:GOARCH = $arch
    go build -trimpath -ldflags "-s -w -X tunnel-client/internal/agent.agentVersion=$version" -o $out ./cmd/tunnel-agent
    if ($LASTEXITCODE -ne 0) { throw "build failed for $target" }
}

Write-Host "==> Agent binaries built in $OutDir (version $version)"

if ($NoPackage) {
    Write-Host "==> Skipping install packages (-NoPackage)"
    exit 0
}

# The packager (build/agentpkg) is a host tool: clear GOOS/GOARCH so "go run"
# executes on this host instead of cross-compiling for the last target.
if (Test-Path Env:GOOS) { Remove-Item Env:GOOS }
if (Test-Path Env:GOARCH) { Remove-Item Env:GOARCH }
$packagesDir = Join-Path $OutDir "packages"
New-Item -ItemType Directory -Force -Path $packagesDir | Out-Null
$packagesDirAbs = (Resolve-Path $packagesDir).Path
$pkgToolDir = Join-Path (Get-Location) "build\agentpkg"

foreach ($target in $Targets) {
    $parts = $target.Split("/")
    $osName = $parts[0]
    $arch = $parts[1]
    $ext = ""
    if ($osName -eq "windows") { $ext = ".exe" }
    $bin = Join-Path $OutDir ("tunnel-agent-{0}-{1}{2}" -f $osName, $arch, $ext)
    $binAbs = (Resolve-Path $bin).Path
    Write-Host "==> Packaging $target ($version)"
    Push-Location $pkgToolDir
    try {
        go run . -bin $binAbs -os $osName -arch $arch -version $version -out $packagesDirAbs
        if ($LASTEXITCODE -ne 0) { throw "packaging failed for $target" }
    }
    finally { Pop-Location }
}

Write-Host "==> Install packages built in $packagesDir (version $version)"
