; RustDesk LAN Coexisting Windows Installer (Inno Setup 6)
; Installs to C:\Program Files\RustDeskLAN\rustdesk-lan.exe with isolated
; LocalSystem service "RustDeskLAN" for Lock Screen (Winlogon) and UAC control.
; Coexists cleanly alongside official C:\Program Files\RustDesk\rustdesk.exe.

#ifndef MyAppVersion
  #define MyAppVersion "1.5.4"
#endif
#ifndef SourceDir
  #define SourceDir "..\rustdesk-portable"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif
#ifndef IconFile
  #define IconFile "..\res\icon.ico"
#endif

#define MyAppName "RustDesk LAN"
#define MyAppInternalName "RustDeskLAN"
#define MyAppExeName "rustdesk-lan.exe"
#define MyAppServiceName "RustDeskLAN"
#define MyAppServiceDisplayName "RustDesk LAN Service"

[Setup]
AppId={{9C7B4A2E-8F1D-4E63-A5B2-7D3E8F1C4A90}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher=RustDesk LAN
AppPublisherURL=https://github.com/szxypi/rustdesk
DefaultDirName={autopf}\{#MyAppInternalName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
SetupIconFile={#IconFile}
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
OutputDir={#OutputDir}
OutputBaseFilename=rustdesk-lan-{#MyAppVersion}-windows-x64-setup
CloseApplications=no
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut for {#MyAppName}"; GroupDescription: "Additional shortcuts:"
Name: "startup"; Description: "Start {#MyAppName} tray icon when Windows starts"; GroupDescription: "Service and Startup:"

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon
Name: "{commonstartup}\{#MyAppInternalName} Tray"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--tray"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: startup

[Registry]
; Matches src/platform/windows.rs get_valid_subkey() primary install-state lookup.
Root: HKLM; Subkey: "Software\{#MyAppInternalName}\InstallState\{#MyAppInternalName}"; ValueType: string; ValueName: "InstallLocation"; ValueData: "{app}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\{#MyAppInternalName}\InstallState\{#MyAppInternalName}"; ValueType: string; ValueName: "DisplayVersion"; ValueData: "{#MyAppVersion}"; Flags: uninsdeletekey
; Allow LocalSystem service to generate Ctrl+Alt+Del (SendSAS) on the Winlogon Lock Screen.
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; ValueType: dword; ValueName: "SoftwareSASGeneration"; ValueData: "3"; Flags: createvalueifdoesntexist

[Run]
; Configure isolated Windows Firewall rule for rustdesk-lan.exe only.
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""{#MyAppInternalName}"""; Flags: runhidden waituntilterminated
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""{#MyAppInternalName}"" dir=in action=allow program=""{app}\{#MyAppExeName}"" enable=yes"; Flags: runhidden waituntilterminated
; Register and start isolated LocalSystem service "RustDeskLAN" for Lock Screen & UAC control.
Filename: "{sys}\sc.exe"; Parameters: "create {#MyAppServiceName} binPath= ""\""{app}\{#MyAppExeName}\"" --service"" start= auto DisplayName= ""{#MyAppServiceDisplayName}"""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "config {#MyAppServiceName} binPath= ""\""{app}\{#MyAppExeName}\"" --service"" start= auto DisplayName= ""{#MyAppServiceDisplayName}"""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "description {#MyAppServiceName} ""LAN-only high-FPS remote desktop service with Lock Screen and UAC support"""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "failure {#MyAppServiceName} reset= 86400 actions= restart/5000/restart/5000/restart/5000"; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "start {#MyAppServiceName}"; Flags: runhidden waituntilterminated
; Launch RustDesk LAN UI after interactive install.
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\sc.exe"; Parameters: "stop {#MyAppServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "StopRustDeskLANService"
Filename: "{sys}\sc.exe"; Parameters: "delete {#MyAppServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteRustDeskLANService"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM {#MyAppExeName}"; Flags: runhidden waituntilterminated; RunOnceId: "KillRustDeskLAN"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""{#MyAppInternalName}"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveRustDeskLANFirewall"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  { Stop and remove only an existing RustDeskLAN service/process before upgrading files. Never touch official RustDesk. }
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#MyAppServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(500);
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete {#MyAppServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(300);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#MyAppExeName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(300);
end;
