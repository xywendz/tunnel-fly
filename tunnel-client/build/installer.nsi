; TunnelFly Windows installer (NSIS 3, per-machine).
;
; Installs TunnelFly.exe + the privileged visitor service binary
; (tunnel-visitor-svc.exe) + wintun.dll into C:\Program Files\TunnelFly.
; The GUI locates tunnel-visitor-svc.exe and wintun.dll next to its own
; executable, so all three files must live in the same directory.
;
; Administrator rights are required. The installing user is granted Modify
; permission on the install directory so the in-app updater can replace
; TunnelFly.exe without a UAC prompt on every launch. User data/config in
; %APPDATA%\TunnelFly and %ProgramData%\TunnelFly is intentionally kept on
; uninstall.
;
; Expected cwd when compiled: tunnel-client/build (see build/installer.ps1).
; Override with: makensis /DAPP_VERSION=1.2.3 /DAPP_VERSION_NUM=1.2.3.0 installer.nsi

Unicode true

!include "MUI2.nsh"

!ifndef APP_VERSION
  !define APP_VERSION "dev"
!endif
!ifndef APP_VERSION_NUM
  !define APP_VERSION_NUM "0.0.0.0"
!endif

!define APP_NAME "TunnelFly"
!define APP_EXE "TunnelFly.exe"
!define SVC_EXE "tunnel-visitor-svc.exe"
!define APP_REG_KEY "Software\TunnelFly"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\TunnelFly"
!define SERVICE_NAME "TunnelFlyVisitor"

; Installer UI / file icon comes from desktop/build/windows/icon.ico.
!define MUI_ICON "..\desktop\build\windows\icon.ico"
!define MUI_UNICON "..\desktop\build\windows\icon.ico"

Name "${APP_NAME}"
OutFile "..\dist\TunnelFly-setup-windows-amd64.exe"
InstallDir "$PROGRAMFILES64\${APP_NAME}"
InstallDirRegKey HKLM "${APP_REG_KEY}" "InstallDir"
RequestExecutionLevel admin
SetCompressor /SOLID lzma

Function .onInit
  ; Keep HKLM lookups out of the 32-bit registry redirect on 64-bit Windows.
  SetRegView 64
FunctionEnd

; Version resource shown in Explorer / Add or Remove Programs.
VIProductVersion "${APP_VERSION_NUM}"
VIAddVersionKey "ProductName" "TunnelFly"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "FileVersion" "${APP_VERSION_NUM}"
VIAddVersionKey "FileDescription" "TunnelFly Remote Access Client"
VIAddVersionKey "CompanyName" "TunnelFly"
VIAddVersionKey "LegalCopyright" "TunnelFly"

; --- Interfaces -----------------------------------------------------------
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "SimpChinese"

; Stop running GUI and visitor service so locked exe/dll files can be replaced.
Function StopRunningFiles
  ; The GUI minimises to the tray on WM_CLOSE, so ask nicely first and then
  ; force-terminate anything still holding the executables.
  nsExec::Exec 'taskkill /IM ${APP_EXE}'
  Pop $0
  Sleep 700
  nsExec::Exec 'taskkill /F /IM ${APP_EXE}'
  Pop $0
  ; Visitor service (may be absent or already stopped).
  nsExec::Exec 'sc.exe stop ${SERVICE_NAME}'
  Pop $0
  Sleep 1500
FunctionEnd

; --- Install --------------------------------------------------------------
Section "Install" SEC_INSTALL
  Call StopRunningFiles

  SetOutPath "$INSTDIR"
  File "..\dist\${APP_EXE}"
  File "..\dist\${SVC_EXE}"
  File "..\dist\wintun.dll"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Start menu + desktop shortcuts. Overwrite on reinstall so they stay valid.
  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}"
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\Uninstall.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortCut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}"

  ; Let the installing user update in place without a UAC prompt on every
  ; launch. Program Files stays per-machine; only this app folder is granted.
  ReadEnvStr $0 USERDOMAIN
  ReadEnvStr $1 USERNAME
  nsExec::ExecToLog 'icacls "$INSTDIR" /grant "$0\$1:(OI)(CI)M" /T'

  ; Register an install location and an entry in Add/Remove Programs.
  SetRegView 64
  WriteRegStr HKLM "${APP_REG_KEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "TunnelFly"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE},0"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
SectionEnd

; --- Uninstall ------------------------------------------------------------
Section "Uninstall"
  ; Remove the visitor service first: it runs tunnel-visitor-svc.exe from this
  ; directory and would keep the files locked (or stay registered pointing to
  ; a deleted binary).
  nsExec::Exec 'sc.exe stop ${SERVICE_NAME}'
  Pop $0
  Sleep 1500
  nsExec::Exec 'sc.exe delete ${SERVICE_NAME}'
  Pop $0

  nsExec::Exec 'taskkill /IM ${APP_EXE}'
  Pop $0
  Sleep 700
  nsExec::Exec 'taskkill /F /IM ${APP_EXE}'
  Pop $0

  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\${SVC_EXE}"
  Delete "$INSTDIR\wintun.dll"
  Delete "$INSTDIR\Uninstall.exe"
  ; The install dir is dedicated to TunnelFly; remove anything left behind.
  RMDir /r "$INSTDIR"

  Delete "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\Uninstall.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"
  Delete "$DESKTOP\${APP_NAME}.lnk"

  ; %APPDATA%\TunnelFly (user settings) and %ProgramData%\TunnelFly (service
  ; config, pairing tokens) are deliberately left untouched.

  SetRegView 64
  DeleteRegKey HKLM "${APP_REG_KEY}"
  DeleteRegKey HKLM "${UNINST_KEY}"
SectionEnd
