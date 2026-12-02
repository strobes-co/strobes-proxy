; Inno Setup script for the Strobes Proxy desktop app (per-user, no admin rights).
; Build: iscc /DAppVersion=0.2.0 /DSourceExe=path\to\strobes-proxy.exe /DOutDir=dist packaging\windows-installer.iss
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceExe
  #define SourceExe "..\target\release\strobes-proxy.exe"
#endif
#ifndef OutDir
  #define OutDir "..\dist"
#endif

[Setup]
AppId={{6B0F2C3E-6E8B-4C1D-9A6E-5E2B7D0A9C41}
AppName=Strobes Proxy
AppVersion={#AppVersion}
AppPublisher=Strobes
AppPublisherURL=https://strobes.co
DefaultDirName={localappdata}\Programs\Strobes Proxy
DefaultGroupName=Strobes Proxy
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir={#OutDir}
OutputBaseFilename=Strobes-Proxy-{#AppVersion}-windows-x86_64-setup
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\Strobes Proxy.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional shortcuts:"

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "Strobes Proxy.exe"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Strobes Proxy"; Filename: "{app}\Strobes Proxy.exe"
Name: "{group}\Uninstall Strobes Proxy"; Filename: "{uninstallexe}"
Name: "{userdesktop}\Strobes Proxy"; Filename: "{app}\Strobes Proxy.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Strobes Proxy.exe"; Description: "Launch Strobes Proxy"; Flags: nowait postinstall skipifsilent
