# Build the Windows Wails3 desktop GUI (TunnelFly.exe).
# Pure Go on Windows: CGO_ENABLED=0, no mingw-w64 gcc needed.
# NOTE: keep this script ASCII-only. Windows PowerShell 5.1 decodes BOM-less
# UTF-8 .ps1 files as ANSI, which corrupts non-ASCII text and breaks parsing.
$ErrorActionPreference = "Stop"
$root = Join-Path (Join-Path $PSScriptRoot "..") "."
Set-Location (Resolve-Path $root)

$env:GOWORK = "off"
$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$arch = if ($env:GOARCH_TARGET) { $env:GOARCH_TARGET } else { "amd64" }
$env:GOARCH = $arch

Write-Host "==> Generating build-time TLS certificate"
go run ./build/gencert
if ($LASTEXITCODE -ne 0) { throw "gencert failed" }

$version = "dev"
try { $version = (git describe --tags --always 2>$null).Trim() }
catch { }
if (-not $version) { $version = "dev" }

$desktop = Join-Path (Get-Location) "desktop"
$dist = Join-Path (Get-Location) "dist"
New-Item -ItemType Directory -Force -Path $dist | Out-Null
$output = if ($arch -eq "amd64") {
    Join-Path $dist "TunnelFly.exe"
} else {
    Join-Path $dist "TunnelFly-windows-$arch.exe"
}

Push-Location $desktop
try {
    # ---- 1. Generate Wails3 bindings from the Go services ----
    Write-Host "==> Generating Wails3 bindings"
    # wails3 occasionally fails its first package load (stale Go build cache /
    # locked bindings directory), so retry a couple of times before giving up.
    $bindingsOk = $false
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        wails3 generate bindings
        if ($LASTEXITCODE -eq 0) { $bindingsOk = $true; break }
        Write-Host "==> wails3 generate bindings failed (attempt $attempt, exit $LASTEXITCODE)"
        Start-Sleep -Seconds 2
    }
    if (-not $bindingsOk) { throw "wails3 generate bindings failed" }

    # ---- 2. Build the React frontend embedded via //go:embed all:frontend/dist ----
    Write-Host "==> Building frontend"
    Push-Location frontend
    try {
        npm ci --no-audit --no-fund
        if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
        npm run build
        if ($LASTEXITCODE -ne 0) { throw "npm run build failed" }
    }
    finally { Pop-Location }

    # ---- 3. Windows icon / manifest / version info as a linked .syso ----
    $syso = "rsrc_windows_$arch.syso"
    Write-Host "==> Generating Windows resource: $syso"
    wails3 generate syso `
        -icon build/windows/icon.ico `
        -manifest build/windows/wails.exe.manifest `
        -info build/windows/info.json `
        -arch $arch -out $syso
    if ($LASTEXITCODE -ne 0) { throw "wails3 generate syso failed" }

    # ---- 4. Pure-Go build of the GUI entry ----
    Write-Host "==> Building $output"
    go build -trimpath -ldflags "-s -w -H windowsgui -X tunnel-client/desktop/internal/selfupdate.Version=$version" -o $output .
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }
}
finally {
    Remove-Item -Force rsrc_windows_*.syso -ErrorAction SilentlyContinue
    Pop-Location
}

# ---- 5. Guard against linking a stub instead of the wails3 GUI ----
$buildInfo = (go version -m $output) -join "`n"
if ($buildInfo -notmatch "github.com/wailsapp/wails/v3") {
    Remove-Item -Force $output
    throw "The binary does not contain the wails3 GUI entry. Check the build tags in desktop/."
}

$sizeMB = [math]::Round((Get-Item $output).Length / 1MB, 1)
Write-Host "Built $output ($sizeMB MB, pure Go / CGO_ENABLED=0, windows/$arch)"

# ---- 6. Ship the privileged visitor service next to the GUI ----
# The GUI's service installer expects tunnel-visitor-svc.exe in its own folder.
$svcOut = if ($arch -eq "amd64") {
    Join-Path $dist "tunnel-visitor-svc.exe"
} else {
    Join-Path $dist "tunnel-visitor-svc-windows-$arch.exe"
}
# Windows locks an executable / mapped DLL while the TunnelFlyVisitor service
# is running from dist/. Retry only when the failure is a file-in-use error;
# real compile errors are rethrown immediately.
function Invoke-WithFileLockRetry {
    param([string]$Target, [scriptblock]$Action)
    $lastErr = $null
    for ($attempt = 0; $attempt -lt 3; $attempt++) {
        try {
            & $Action
            return
        }
        catch {
            $lastErr = $_
            if ($lastErr.Exception.Message -notmatch '(?i)(in use|being used by another process|access is denied|sharing violation)') {
                throw
            }
            if ($attempt -eq 0) {
                Write-Host "==> $Target is in use; stopping TunnelFlyVisitor service to update it"
                # Best effort: stopping the LocalSystem service releases exe/DLL locks.
                & sc.exe stop TunnelFlyVisitor 2>$null | Out-Null
                Start-Sleep -Seconds 2
            }
            else {
                Start-Sleep -Seconds 1
            }
        }
    }
    throw "Cannot replace $Target (in use by another process). Stop the TunnelFlyVisitor service ('sc.exe stop TunnelFlyVisitor' as Administrator, or click 'Stop privileged service' in the GUI) and close any running TunnelFly processes, then re-run. Details: $($lastErr.Exception.Message)"
}

# Always rebuild the privileged service so its auth protocol version matches
# the GUI. Reusing an old dist/tunnel-visitor-svc.exe left the service running
# pre-host_id code after an upgrade and made every visitor login fail.
Write-Host "==> Building $svcOut"
Invoke-WithFileLockRetry -Target $svcOut -Action {
    go build -trimpath -ldflags "-s -w -X main.serviceVersion=$version" -o $svcOut ./cmd/tunnel-visitor-svc
    if ($LASTEXITCODE -ne 0) { throw "go build tunnel-visitor-svc failed (exit $LASTEXITCODE)" }
}
Write-Host "Privileged service binary ready: $svcOut"

# ---- 7. Ship WinTUN DLL side-by-side with the privileged service ----
# golang.zx2c4.com/wintun loads "wintun.dll" from the service executable's
# directory (or System32) via LoadLibraryEx. The service also embeds the DLL
# and extracts it on startup, but shipping it avoids any first-run write.
# Skip the copy if the DLL is unchanged so a running service never blocks the
# build; only stop the service when a real DLL upgrade requires replacement.
$wintunSrc = if ($arch -eq "arm64") {
    Join-Path (Get-Location) "internal/visitor/wintun/wintun-arm64.dll"
} else {
    Join-Path (Get-Location) "internal/visitor/wintun/wintun-amd64.dll"
}
$wintunOut = Join-Path $dist "wintun.dll"
if (-not (Test-Path $wintunSrc)) {
    throw "WinTUN DLL missing: $wintunSrc"
}
$srcHash = (Get-FileHash -Algorithm SHA256 -Path $wintunSrc).Hash
$needCopy = $true
if (Test-Path $wintunOut) {
    try {
        if ((Get-FileHash -Algorithm SHA256 -Path $wintunOut).Hash -eq $srcHash) {
            $needCopy = $false
        }
    }
    catch {
        # Destination is locked; let Invoke-WithFileLockRetry handle it.
    }
}
if ($needCopy) {
    Invoke-WithFileLockRetry -Target $wintunOut -Action {
        Copy-Item -Force $wintunSrc $wintunOut -ErrorAction Stop
    }
}
Write-Host "WinTUN DLL ready: $wintunOut"

# ---- 8. Optional Windows installer (NSIS) ----
# Requires NSIS 3 (makensis). Set TF_NO_INSTALLER=1 to skip.
if ($env:TF_NO_INSTALLER -ne '1') {
    if ($arch -eq "amd64") {
        $makensis = Get-Command makensis -ErrorAction SilentlyContinue
        if ($makensis) {
            Write-Host "==> Building Windows installer (NSIS)"
            & (Join-Path $PSScriptRoot "installer.ps1")
        }
        else {
            Write-Host "==> makensis not found; skipping installer. Install NSIS 3 and add it to PATH, or set TF_NO_INSTALLER=1 to silence."
        }
    }
    else {
        Write-Host "==> Skipping installer (only amd64 is packaged)"
    }
}
