@echo off
setlocal
set GOWORK=off
set CGO_ENABLED=0
set GOOS=windows
if "%GOMODCACHE%"=="" set GOMODCACHE=%USERPROFILE%\go\pkg\mod

echo [1/5] Generating Wails3 bindings...
wails3 generate bindings
if errorlevel 1 exit /b 1

echo [2/5] Building frontend...
pushd frontend
call npm install --no-audit --no-fund
if errorlevel 1 exit /b 1
call npm run build
if errorlevel 1 exit /b 1
popd

echo [3/5] Building TunnelFly.exe...
set "VERSION=dev"
for /f "delims=" %%v in ('git describe --tags --always 2^>nul') do set "VERSION=%%v"
if not exist bin mkdir bin
go build -trimpath -ldflags="-w -s -X tunnel-client/desktop/internal/selfupdate.Version=%VERSION%" -o bin\TunnelFly.exe .
if errorlevel 1 exit /b 1

echo [4/5] Building tunnel-visitor-svc.exe...
pushd ..
go build -trimpath -ldflags="-w -s -X main.serviceVersion=%VERSION%" -o desktop\bin\tunnel-visitor-svc.exe .\cmd\tunnel-visitor-svc
if errorlevel 1 exit /b 1
popd

echo [5/5] Copying WinTUN DLL...
if not exist "..\internal\visitor\wintun\wintun-amd64.dll" (
  echo Missing WinTUN DLL: ..\internal\visitor\wintun\wintun-amd64.dll
  exit /b 1
)
rem Skip the copy when the DLL is unchanged: Windows locks a mapped wintun.dll
rem while the service is running, so a redundant copy would fail as "file in use".
fc /B "..\internal\visitor\wintun\wintun-amd64.dll" "bin\wintun.dll" >nul 2>nul
if errorlevel 1 (
  copy /Y "..\internal\visitor\wintun\wintun-amd64.dll" "bin\wintun.dll" >nul
  if errorlevel 1 (
    echo Cannot replace bin\wintun.dll: file is in use. Stop TunnelFlyVisitor service first.
    exit /b 1
  )
)

echo Done: bin\TunnelFly.exe + bin\tunnel-visitor-svc.exe + bin\wintun.dll
endlocal
