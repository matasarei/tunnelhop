; TunnelHop's part of the installer (SPEC §6): the privileged service lives next to the app as
; th-service.exe, and is registered and removed here. The installer runs elevated (per-machine
; install), which is what registering a service needs; the app itself never is.

; What the hooks say, in each of the installer's languages.
!include /CHARSET=UTF8 "${__FILEDIR__}\messages.nsh"

; Runs COMMAND, waits, and leaves its exit code in $0, or -1 when it could not be started. Built-in
; ExecWait, and not the nsExec plugin: that is an unsigned DLL, which Smart App Control can block.
; A blocked plugin leaves $0 as it was, and one that cannot start the command answers "error",
; which NSIS compares as 0: both read as success. The price is a console window while it runs.
!macro TH_RUN COMMAND
  StrCpy $0 -1
  ClearErrors
  ExecWait `${COMMAND}` $0
  ${If} ${Errors}
    StrCpy $0 -1
    ClearErrors
  ${EndIf}
!macroend

; The app is closed before the service is touched. Tauri's own check for a running app comes
; after these hooks and can be cancelled, or fail (it cannot close an app in another session):
; either would leave the service stopped or removed with the old app still open. The app holds
; no state of its own, so closing it loses nothing.
!macro TH_CLOSE_APP
  !insertmacro TH_RUN '"$SYSDIR\taskkill.exe" /F /IM "${MAINBINARYNAME}.exe"'
!macroend

!macro NSIS_HOOK_PREINSTALL
  !insertmacro TH_CLOSE_APP
  ; An upgrade: the running service holds th-service.exe open, so it stops before the files
  ; are replaced. Stopping disconnects and lifts the block, as every stop does. `net stop`
  ; returns once the service has stopped; on a first install there is nothing to stop.
  !insertmacro TH_PRINT STOPPING_MAYBE
  !insertmacro TH_RUN '"$SYSDIR\net.exe" stop TunnelHop'
  !insertmacro TH_LOCK_INSTDIR
!macroend

; th-service.exe runs as LocalSystem from $INSTDIR, so whoever can write to that folder owns the
; PC. Under Program Files it is safe, but the folder page lets an administrator choose another
; one, and a folder made under C:\ gives every signed-in user Modify. So before any file is
; copied (Tauri's SetOutPath has just created the folder), the folder is made Administrators'
; and its permissions are replaced: SYSTEM and Administrators full control, Users and app
; packages read and execute, nothing inherited. Files copied afterwards, and an upgrade's old
; ones once reset, inherit only that. Should any of it fail, nothing is installed. Well-known
; SIDs, because the group names are translated.
!macro TH_LOCK_INSTDIR
  !insertmacro TH_PRINT SECURING
  !insertmacro TH_RUN '"$SYSDIR\icacls.exe" "$INSTDIR" /setowner *S-1-5-32-544 /T /C /Q'
  ${If} $0 = 0
    ; Drops every explicit entry, someone else's included, here and below.
    !insertmacro TH_RUN '"$SYSDIR\icacls.exe" "$INSTDIR" /reset /T /C /Q'
  ${EndIf}
  ${If} $0 = 0
    !insertmacro TH_RUN '"$SYSDIR\icacls.exe" "$INSTDIR" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX *S-1-15-2-1:(OI)(CI)RX /Q'
  ${EndIf}
  ${If} $0 != 0
    !insertmacro TH_ERROR SECURE_FAILED
    Abort
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Registers the service (or points an existing registration at the new file) and starts it.
  !insertmacro TH_PRINT INSTALLING
  !insertmacro TH_RUN '"$INSTDIR\th-service.exe" install'
  ${If} $0 != 0
    !insertmacro TH_WARN INSTALL_FAILED install
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro TH_CLOSE_APP
  ; $UpdateMode is 1 when a newer installer runs this uninstaller to replace the app: then
  ; the service only stops, and its bundles, settings and saved sign-in stay.
  ${If} $UpdateMode = 1
    !insertmacro TH_PRINT STOPPING
    !insertmacro TH_RUN '"$SYSDIR\net.exe" stop TunnelHop'
  ${Else}
    ; Disconnects, lifts the block, removes the service and %ProgramData%\TunnelHop.
    !insertmacro TH_PRINT REMOVING
    !insertmacro TH_RUN '"$INSTDIR\th-service.exe" uninstall'
    ${If} $0 != 0
      !insertmacro TH_WARN REMOVE_FAILED disengage
      ; Nothing is deleted while the service may still be there: th-service.exe is what removes
      ; it and lifts the block, and the uninstaller can be run again. Without that file no
      ; second try could do better, so then the rest goes.
      ${If} ${FileExists} "$INSTDIR\th-service.exe"
        Abort
      ${EndIf}
    ${EndIf}
  ${EndIf}
!macroend
