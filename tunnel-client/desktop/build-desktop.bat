@echo off
setlocal
set GOWORK=off
set CGO_ENABLED=0
set GOOS=windows
if "%GOMODCACHE%"=="" set GOMODCACHE=%USERPROFILE%\go\pkg\mod

echo [1/4] Generating Wails3 bindings...
wails3 generate bindings
if errorlevel 1 exit /b 1

echo [2/4] Building frontend...
pushd frontend
call npm install --no-audit --no-fund
if errorlevel 1 exit /b 1
call npm run build
if errorlevel 1 exit /b 1
popd

echo [3/4] Building TunnelFly.exe...
set "VERSION=dev"
for /f "delims=" %%v in ('git describe --tags --always 2^>nul') do set "VERSION=%%v"
if not exist bin mkdir bin
go build -trimpath -ldflags="-w -s -X tunnel-fly-desktop/internal/selfupdate.Version=%VERSION%" -o bin\TunnelFly.exe .
if errorlevel 1 exit /b 1

echo [4/4] Building tunnel-visitor-svc.exe...
pushd ..
go build -trimpath -ldflags="-w -s" -o desktop\bin\tunnel-visitor-svc.exe .\cmd\tunnel-visitor-svc
if errorlevel 1 exit /b 1
popd

echo Done: bin\TunnelFly.exe + bin\tunnel-visitor-svc.exe
endlocal
