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

!macro NSIS_HOOK_POSTINSTALL
  ; Register and start S8GuardDaemon as an automatic Windows Service so
  ; background protection runs right after installation and across reboots.
  ; Always quote the executable path inside binPath= (prevents CWE-428).
  ${If} ${FileExists} "$INSTDIR\${S8GUARD_DAEMON_EXE}"
    DetailPrint "Registering Studio0808 Guard background protection service..."
    nsExec::ExecToLog '"$SYSDIR\sc.exe" create ${S8GUARD_SERVICE_NAME} binPath= "\"$INSTDIR\${S8GUARD_DAEMON_EXE}\" --service" start= auto DisplayName= "Studio0808 Guard Protection Service"'
    Pop $0
    ${If} $0 != 0
      ; Service already exists (e.g., in-place upgrade): update its binary path and start type.
      nsExec::ExecToLog '"$SYSDIR\sc.exe" config ${S8GUARD_SERVICE_NAME} binPath= "\"$INSTDIR\${S8GUARD_DAEMON_EXE}\" --service" start= auto DisplayName= "Studio0808 Guard Protection Service"'
      Pop $0
    ${EndIf}
    nsExec::ExecToLog '"$SYSDIR\sc.exe" description ${S8GUARD_SERVICE_NAME} "Studio0808 Guard real-time antivirus and signature protection service."'
    Pop $0
    nsExec::ExecToLog '"$SYSDIR\sc.exe" failure ${S8GUARD_SERVICE_NAME} reset= 86400 actions= restart/5000/restart/10000/restart/30000'
    Pop $0
    DetailPrint "Starting Studio0808 Guard background protection service..."
    nsExec::ExecToLog '"$SYSDIR\sc.exe" start ${S8GUARD_SERVICE_NAME}'
    Pop $0
  ${EndIf}

  ; Register Windows Explorer right-click context menu for files, folders and drives
  ; ("使用 Studio0808 Guard 掃描" -> s8guard-ui.exe --scan "%1").
  ${If} ${FileExists} "$INSTDIR\s8guard-ui.exe"
    DetailPrint "Registering Windows Explorer context menu..."
    WriteRegStr HKLM "Software\Classes\*\shell\S8GuardScan" "" "使用 Studio0808 Guard 掃描"
    WriteRegStr HKLM "Software\Classes\*\shell\S8GuardScan" "Icon" '"$INSTDIR\s8guard-ui.exe",0'
    WriteRegStr HKLM "Software\Classes\*\shell\S8GuardScan\command" "" '"$INSTDIR\s8guard-ui.exe" --scan "%1"'

    WriteRegStr HKLM "Software\Classes\Directory\shell\S8GuardScan" "" "使用 Studio0808 Guard 掃描"
    WriteRegStr HKLM "Software\Classes\Directory\shell\S8GuardScan" "Icon" '"$INSTDIR\s8guard-ui.exe",0'
    WriteRegStr HKLM "Software\Classes\Directory\shell\S8GuardScan\command" "" '"$INSTDIR\s8guard-ui.exe" --scan "%1"'

    WriteRegStr HKLM "Software\Classes\Drive\shell\S8GuardScan" "" "使用 Studio0808 Guard 掃描"
    WriteRegStr HKLM "Software\Classes\Drive\shell\S8GuardScan" "Icon" '"$INSTDIR\s8guard-ui.exe",0'
    WriteRegStr HKLM "Software\Classes\Drive\shell\S8GuardScan\command" "" '"$INSTDIR\s8guard-ui.exe" --scan "%1"'

    ; Auto-start the lightweight user-session tray UI minimized on Windows sign-in
    ; so interactive clipboard ClickFix guard & native Toast alerts stay active (v1.10.2, N-03).
    ; Always quote executable path (prevents CWE-428).
    DetailPrint "Registering Studio0808 Guard system-tray autostart..."
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "Studio0808Guard" '"$INSTDIR\s8guard-ui.exe" --minimized'
  ${EndIf}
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

  ; Clean up Windows Explorer right-click context menu & login autostart entries.
  DeleteRegKey HKLM "Software\Classes\*\shell\S8GuardScan"
  DeleteRegKey HKLM "Software\Classes\Directory\shell\S8GuardScan"
  DeleteRegKey HKLM "Software\Classes\Drive\shell\S8GuardScan"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "Studio0808Guard"
!macroend
