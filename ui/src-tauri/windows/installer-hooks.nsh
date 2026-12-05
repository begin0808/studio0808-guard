; SPDX-License-Identifier: MPL-2.0
;
; Studio0808 Guard — Tauri v2 NSIS installer hooks (FC-12).
; Wired in via `bundle.windows.nsis.installerHooks` in tauri.conf.json.
;
; s8guard-daemon.exe and s8guard-cli.exe are bundled as Tauri `externalBin`
; sidecars, so they live in $INSTDIR next to s8guard-ui.exe (the first location
; daemon_launcher.rs searches).

!include LogicLib.nsh

!define S8GUARD_DAEMON_EXE "s8guard-daemon.exe"
!define S8GUARD_SERVICE_NAME "S8GuardDaemon"

; Stops every running daemon so its binary can be replaced or removed and so the
; ransomware canary shield cannot react to the canary cleanup below.
!macro S8GUARD_STOP_DAEMON
  DetailPrint "Stopping Studio0808 Guard background protection..."
  ; Windows Service mode (no-op with a harmless error if the service is absent).
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop ${S8GUARD_SERVICE_NAME}'
  Pop $0
  ; Console / tray-launched instances started by the UI ("one-click start").
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /T /IM ${S8GUARD_DAEMON_EXE}'
  Pop $0
  Sleep 1500
!macroend

!macro NSIS_HOOK_PREINSTALL
  ; Upgrades: release the old daemon's file lock before files are overwritten.
  !insertmacro S8GUARD_STOP_DAEMON
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro S8GUARD_STOP_DAEMON

  ; Remove the ransomware canary decoy files planted by the canary shield
  ; (s8guard-daemon --cleanup-canaries cleans ProgramData and the current user's
  ; LOCALAPPDATA data directories and only deletes decoys it recorded itself).
  ${If} ${FileExists} "$INSTDIR\${S8GUARD_DAEMON_EXE}"
    DetailPrint "Removing Studio0808 Guard ransomware canary decoy files..."
    nsExec::ExecToLog '"$INSTDIR\${S8GUARD_DAEMON_EXE}" --cleanup-canaries'
    Pop $0
    ${If} $0 != 0
      DetailPrint "Canary cleanup reported exit code $0 (continuing uninstall)."
    ${EndIf}
  ${EndIf}

  ; Never leave a dangling privileged service registration pointing at a
  ; binary that is about to be deleted.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete ${S8GUARD_SERVICE_NAME}'
  Pop $0
!macroend
