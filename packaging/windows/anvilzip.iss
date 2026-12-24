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
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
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

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked
Name: "associations"; Description: "Register AnvilZip as an archive handler (.zip, .7z, .tar.zst, .tar.gz, .tar.xz, .rar)"; GroupDescription: "Windows integration:"
Name: "contextmenu"; Description: "Add Windows Explorer context menu entries"; GroupDescription: "Windows integration:"
Name: "addtopath"; Description: "Add AnvilZip to the user PATH (for anvilzip and anvilzip-cli)"; GroupDescription: "Command-line integration:"; Flags: unchecked

[Files]
Source: "{#SourceDir}\anvilzip.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\anvilzip-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-MIT"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-APACHE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\AnvilZip"; Filename: "{app}\anvilzip.exe"; IconFilename: "{app}\anvilzip.exe"
Name: "{autodesktop}\AnvilZip"; Filename: "{app}\anvilzip.exe"; IconFilename: "{app}\anvilzip.exe"; Tasks: desktopicon

[Registry]
; ProgID for supported archives
Root: HKA; Subkey: "Software\Classes\AnvilZip.Archive"; ValueType: string; ValueData: "AnvilZip Archive"; Flags: uninsdeletekey; Tasks: associations
Root: HKA; Subkey: "Software\Classes\AnvilZip.Archive\DefaultIcon"; ValueType: string; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: associations
Root: HKA; Subkey: "Software\Classes\AnvilZip.Archive\shell\open\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --open ""%1"""; Flags: uninsdeletekey; Tasks: associations

#sub RegisterArchiveExt
Root: HKA; Subkey: "Software\Classes\.{#Ext}\OpenWithProgids"; ValueType: string; ValueName: "AnvilZip.Archive"; ValueData: ""; Flags: uninsdeletevalue; Tasks: associations
Root: HKA; Subkey: "Software\Classes\SystemFileAssociations\.{#Ext}\shell\AnvilZipOpen"; ValueType: string; ValueData: "Open with AnvilZip"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\SystemFileAssociations\.{#Ext}\shell\AnvilZipOpen"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\SystemFileAssociations\.{#Ext}\shell\AnvilZipOpen\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --open ""%1"""; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\SystemFileAssociations\.{#Ext}\shell\AnvilZipExtractHere"; ValueType: string; ValueData: "Extract Here"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\SystemFileAssociations\.{#Ext}\shell\AnvilZipExtractHere"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\SystemFileAssociations\.{#Ext}\shell\AnvilZipExtractHere\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --extract-here ""%1"""; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\SystemFileAssociations\.{#Ext}\shell\AnvilZipExtractTo"; ValueType: string; ValueData: "Extract to..."; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\SystemFileAssociations\.{#Ext}\shell\AnvilZipExtractTo"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\SystemFileAssociations\.{#Ext}\shell\AnvilZipExtractTo\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --extract-to ""%1"""; Flags: uninsdeletekey; Tasks: contextmenu
#endsub

#define Ext "zip"
#expr RegisterArchiveExt
#define Ext "7z"
#expr RegisterArchiveExt
#define Ext "zst"
#expr RegisterArchiveExt
#define Ext "tzst"
#expr RegisterArchiveExt
#define Ext "gz"
#expr RegisterArchiveExt
#define Ext "tgz"
#expr RegisterArchiveExt
#define Ext "xz"
#expr RegisterArchiveExt
#define Ext "txz"
#expr RegisterArchiveExt
#define Ext "rar"
#expr RegisterArchiveExt

; Context menu for all files and folders
Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZipAdd"; ValueType: string; ValueData: "Add to AnvilZip archive..."; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZipAdd"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZipAdd\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --add ""%1"""; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\AnvilZipAdd"; ValueType: string; ValueData: "Add to AnvilZip archive..."; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\AnvilZipAdd"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\AnvilZipAdd\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --add ""%1"""; Flags: uninsdeletekey; Tasks: contextmenu

[Code]
const
  EnvKey = 'Environment';

function NormalizePathSegment(const S: string): string;
begin
  Result := RemoveBackslashUnlessRoot(Trim(S));
end;

function PathContainsDir(const PathValue, NormalizedDir: string): Boolean;
var
  Remaining, Segment: string;
  SepPos: Integer;
begin
  Result := False;
  Remaining := PathValue;
  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Segment := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Segment := Remaining;
      Remaining := '';
    end;

    if CompareText(NormalizePathSegment(Segment), NormalizedDir) = 0 then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

procedure AddDirToUserPath(const Dir: string);
var
  CurrentPath, NormalizedDir, Updated: string;
begin
  NormalizedDir := NormalizePathSegment(Dir);
  if NormalizedDir = '' then
    Exit;

  if not RegQueryStringValue(HKEY_CURRENT_USER, EnvKey, 'Path', CurrentPath) then
    CurrentPath := '';

  if PathContainsDir(CurrentPath, NormalizedDir) then
    Exit;

  if CurrentPath = '' then
    Updated := NormalizedDir
  else if CurrentPath[Length(CurrentPath)] = ';' then
    Updated := CurrentPath + NormalizedDir + ';'
  else
    Updated := CurrentPath + ';' + NormalizedDir;

  RegWriteExpandStringValue(HKEY_CURRENT_USER, EnvKey, 'Path', Updated);
end;

procedure RemoveDirFromUserPath(const Dir: string);
var
  CurrentPath, NormalizedDir, Remaining, Segment, Updated: string;
  SepPos: Integer;
  HasTrailingSep, FirstKept, Changed: Boolean;
begin
  NormalizedDir := NormalizePathSegment(Dir);
  if NormalizedDir = '' then
    Exit;

  if not RegQueryStringValue(HKEY_CURRENT_USER, EnvKey, 'Path', CurrentPath) then
    Exit;

  HasTrailingSep := (CurrentPath <> '') and (CurrentPath[Length(CurrentPath)] = ';');
  if HasTrailingSep then
    Remaining := Copy(CurrentPath, 1, Length(CurrentPath) - 1)
  else
    Remaining := CurrentPath;

  Updated := '';
  FirstKept := True;
  Changed := False;
  if Remaining <> '' then
  begin
    repeat
      SepPos := Pos(';', Remaining);
      if SepPos > 0 then
      begin
        Segment := Copy(Remaining, 1, SepPos - 1);
        Delete(Remaining, 1, SepPos);
      end
      else
      begin
        Segment := Remaining;
        Remaining := '';
      end;

      if CompareText(NormalizePathSegment(Segment), NormalizedDir) = 0 then
      begin
        Changed := True;
      end
      else
      begin
        if not FirstKept then
          Updated := Updated + ';';
        Updated := Updated + Segment;
        FirstKept := False;
      end;
    until SepPos = 0;
  end;

  if Changed then
  begin
    if HasTrailingSep and (Updated <> '') then
      Updated := Updated + ';';
    RegWriteExpandStringValue(HKEY_CURRENT_USER, EnvKey, 'Path', Updated);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AddDirToUserPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    RemoveDirFromUserPath(ExpandConstant('{app}'));
end;
