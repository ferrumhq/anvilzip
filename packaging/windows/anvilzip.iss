#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif

#ifndef SourceDir
  #define SourceDir "..\..\target\release"
#endif

[Setup]
AppId={{7B6F8C91-3D4A-4B2E-9F51-6E8A2C1D4B30}
AppName=AnvilZip
AppVersion={#AppVersion}
AppPublisher=FerrumHQ
AppPublisherURL=https://github.com/ferrumhq/anvilzip
AppSupportURL=https://github.com/ferrumhq/anvilzip/issues
DefaultDirName={autopf}\AnvilZip
DefaultGroupName=AnvilZip
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableWelcomePage=yes
DisableDirPage=no
DisableProgramGroupPage=yes
DisableReadyPage=yes
DisableFinishedPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=commandline
SetupIconFile=..\icons\anvilzip.ico
WizardSmallImageFile=..\windows\wizard-small.bmp
UninstallDisplayIcon={app}\anvilzip.exe,0
ChangesAssociations=yes
ChangesEnvironment=yes
CloseApplications=yes
RestartApplications=no
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
OutputBaseFilename=AnvilZip-Setup-x64

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#SourceDir}\anvilzip.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\anvilzip-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-MIT"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-APACHE"; DestDir: "{app}"; Flags: ignoreversion

[Run]
Filename: "{app}\anvilzip.exe"; Parameters: "--setup-integration"; Flags: nowait skipifsilent

[UninstallRun]
Filename: "{app}\anvilzip.exe"; Parameters: "--remove-integration"; Flags: runhidden; RunOnceId: "RemoveAnvilZipIntegration"

[Code]
procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = wpSelectDir then
  begin
    WizardForm.NextButton.Caption := 'Install';
    WizardForm.BackButton.Visible := False;
  end;
end;
