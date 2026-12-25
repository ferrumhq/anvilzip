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
Name: "assoc_zip"; Description: "Associate with .zip archives"; GroupDescription: "Default archive associations:"
Name: "assoc_7z"; Description: "Associate with .7z archives"; GroupDescription: "Default archive associations:"
Name: "assoc_rar"; Description: "Associate with .rar archives"; GroupDescription: "Default archive associations:"
Name: "assoc_tar_zst"; Description: "Associate with .tar.zst / .tzst archives"; GroupDescription: "Default archive associations:"
Name: "assoc_tar_gz"; Description: "Associate with .tar.gz / .tgz archives"; GroupDescription: "Default archive associations:"
Name: "assoc_tar_xz"; Description: "Associate with .tar.xz / .txz archives"; GroupDescription: "Default archive associations:"
Name: "contextmenu"; Description: "Add AnvilZip submenu to Windows Explorer context menu"; GroupDescription: "Windows integration:"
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
#define AnyAssocTask "assoc_zip or assoc_7z or assoc_rar or assoc_tar_zst or assoc_tar_gz or assoc_tar_xz"

; Windows Default Apps capabilities registration
Root: HKA; Subkey: "Software\AnvilZip"; Flags: uninsdeletekey; Tasks: {#AnyAssocTask}
Root: HKA; Subkey: "Software\AnvilZip\Capabilities"; ValueType: string; ValueName: "ApplicationName"; ValueData: "AnvilZip"; Flags: uninsdeletekey; Tasks: {#AnyAssocTask}
Root: HKA; Subkey: "Software\AnvilZip\Capabilities"; ValueType: string; ValueName: "ApplicationDescription"; ValueData: "Security-first sandboxed archive manager"; Flags: uninsdeletekey; Tasks: {#AnyAssocTask}
Root: HKA; Subkey: "Software\RegisteredApplications"; ValueType: string; ValueName: "AnvilZip"; ValueData: "Software\AnvilZip\Capabilities"; Flags: uninsdeletevalue; Tasks: {#AnyAssocTask}

; Per-format ProgIDs
Root: HKA; Subkey: "Software\Classes\AnvilZip.zip"; ValueType: string; ValueData: "AnvilZip ZIP Archive"; Flags: uninsdeletekey; Tasks: assoc_zip
Root: HKA; Subkey: "Software\Classes\AnvilZip.zip\DefaultIcon"; ValueType: string; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: assoc_zip
Root: HKA; Subkey: "Software\Classes\AnvilZip.zip\shell\open\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --open ""%1"""; Flags: uninsdeletekey; Tasks: assoc_zip

Root: HKA; Subkey: "Software\Classes\AnvilZip.7z"; ValueType: string; ValueData: "AnvilZip 7Z Archive"; Flags: uninsdeletekey; Tasks: assoc_7z
Root: HKA; Subkey: "Software\Classes\AnvilZip.7z\DefaultIcon"; ValueType: string; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: assoc_7z
Root: HKA; Subkey: "Software\Classes\AnvilZip.7z\shell\open\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --open ""%1"""; Flags: uninsdeletekey; Tasks: assoc_7z

Root: HKA; Subkey: "Software\Classes\AnvilZip.rar"; ValueType: string; ValueData: "AnvilZip RAR Archive"; Flags: uninsdeletekey; Tasks: assoc_rar
Root: HKA; Subkey: "Software\Classes\AnvilZip.rar\DefaultIcon"; ValueType: string; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: assoc_rar
Root: HKA; Subkey: "Software\Classes\AnvilZip.rar\shell\open\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --open ""%1"""; Flags: uninsdeletekey; Tasks: assoc_rar

Root: HKA; Subkey: "Software\Classes\AnvilZip.tarzst"; ValueType: string; ValueData: "AnvilZip Zstandard Archive"; Flags: uninsdeletekey; Tasks: assoc_tar_zst
Root: HKA; Subkey: "Software\Classes\AnvilZip.tarzst\DefaultIcon"; ValueType: string; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: assoc_tar_zst
Root: HKA; Subkey: "Software\Classes\AnvilZip.tarzst\shell\open\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --open ""%1"""; Flags: uninsdeletekey; Tasks: assoc_tar_zst

Root: HKA; Subkey: "Software\Classes\AnvilZip.targz"; ValueType: string; ValueData: "AnvilZip Gzip Archive"; Flags: uninsdeletekey; Tasks: assoc_tar_gz
Root: HKA; Subkey: "Software\Classes\AnvilZip.targz\DefaultIcon"; ValueType: string; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: assoc_tar_gz
Root: HKA; Subkey: "Software\Classes\AnvilZip.targz\shell\open\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --open ""%1"""; Flags: uninsdeletekey; Tasks: assoc_tar_gz

Root: HKA; Subkey: "Software\Classes\AnvilZip.tarxz"; ValueType: string; ValueData: "AnvilZip XZ Archive"; Flags: uninsdeletekey; Tasks: assoc_tar_xz
Root: HKA; Subkey: "Software\Classes\AnvilZip.tarxz\DefaultIcon"; ValueType: string; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: assoc_tar_xz
Root: HKA; Subkey: "Software\Classes\AnvilZip.tarxz\shell\open\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --open ""%1"""; Flags: uninsdeletekey; Tasks: assoc_tar_xz

; Per-extension file associations, OpenWithProgids, and Capabilities
Root: HKA; Subkey: "Software\Classes\.zip"; ValueType: string; ValueName: ""; ValueData: "AnvilZip.zip"; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_zip
Root: HKA; Subkey: "Software\Classes\.zip\OpenWithProgids"; ValueType: string; ValueName: "AnvilZip.zip"; ValueData: ""; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_zip
Root: HKA; Subkey: "Software\AnvilZip\Capabilities\FileAssociations"; ValueType: string; ValueName: ".zip"; ValueData: "AnvilZip.zip"; Flags: uninsdeletevalue; Tasks: assoc_zip

Root: HKA; Subkey: "Software\Classes\.7z"; ValueType: string; ValueName: ""; ValueData: "AnvilZip.7z"; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_7z
Root: HKA; Subkey: "Software\Classes\.7z\OpenWithProgids"; ValueType: string; ValueName: "AnvilZip.7z"; ValueData: ""; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_7z
Root: HKA; Subkey: "Software\AnvilZip\Capabilities\FileAssociations"; ValueType: string; ValueName: ".7z"; ValueData: "AnvilZip.7z"; Flags: uninsdeletevalue; Tasks: assoc_7z

Root: HKA; Subkey: "Software\Classes\.rar"; ValueType: string; ValueName: ""; ValueData: "AnvilZip.rar"; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_rar
Root: HKA; Subkey: "Software\Classes\.rar\OpenWithProgids"; ValueType: string; ValueName: "AnvilZip.rar"; ValueData: ""; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_rar
Root: HKA; Subkey: "Software\AnvilZip\Capabilities\FileAssociations"; ValueType: string; ValueName: ".rar"; ValueData: "AnvilZip.rar"; Flags: uninsdeletevalue; Tasks: assoc_rar

Root: HKA; Subkey: "Software\Classes\.tzst"; ValueType: string; ValueName: ""; ValueData: "AnvilZip.tarzst"; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_tar_zst
Root: HKA; Subkey: "Software\Classes\.tzst\OpenWithProgids"; ValueType: string; ValueName: "AnvilZip.tarzst"; ValueData: ""; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_tar_zst
Root: HKA; Subkey: "Software\AnvilZip\Capabilities\FileAssociations"; ValueType: string; ValueName: ".tzst"; ValueData: "AnvilZip.tarzst"; Flags: uninsdeletevalue; Tasks: assoc_tar_zst

Root: HKA; Subkey: "Software\Classes\.zst"; ValueType: string; ValueName: ""; ValueData: "AnvilZip.tarzst"; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_tar_zst
Root: HKA; Subkey: "Software\Classes\.zst\OpenWithProgids"; ValueType: string; ValueName: "AnvilZip.tarzst"; ValueData: ""; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_tar_zst
Root: HKA; Subkey: "Software\AnvilZip\Capabilities\FileAssociations"; ValueType: string; ValueName: ".zst"; ValueData: "AnvilZip.tarzst"; Flags: uninsdeletevalue; Tasks: assoc_tar_zst

Root: HKA; Subkey: "Software\Classes\.tgz"; ValueType: string; ValueName: ""; ValueData: "AnvilZip.targz"; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_tar_gz
Root: HKA; Subkey: "Software\Classes\.tgz\OpenWithProgids"; ValueType: string; ValueName: "AnvilZip.targz"; ValueData: ""; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_tar_gz
Root: HKA; Subkey: "Software\AnvilZip\Capabilities\FileAssociations"; ValueType: string; ValueName: ".tgz"; ValueData: "AnvilZip.targz"; Flags: uninsdeletevalue; Tasks: assoc_tar_gz

Root: HKA; Subkey: "Software\Classes\.gz"; ValueType: string; ValueName: ""; ValueData: "AnvilZip.targz"; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_tar_gz
Root: HKA; Subkey: "Software\Classes\.gz\OpenWithProgids"; ValueType: string; ValueName: "AnvilZip.targz"; ValueData: ""; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_tar_gz
Root: HKA; Subkey: "Software\AnvilZip\Capabilities\FileAssociations"; ValueType: string; ValueName: ".gz"; ValueData: "AnvilZip.targz"; Flags: uninsdeletevalue; Tasks: assoc_tar_gz

Root: HKA; Subkey: "Software\Classes\.txz"; ValueType: string; ValueName: ""; ValueData: "AnvilZip.tarxz"; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_tar_xz
Root: HKA; Subkey: "Software\Classes\.txz\OpenWithProgids"; ValueType: string; ValueName: "AnvilZip.tarxz"; ValueData: ""; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_tar_xz
Root: HKA; Subkey: "Software\AnvilZip\Capabilities\FileAssociations"; ValueType: string; ValueName: ".txz"; ValueData: "AnvilZip.tarxz"; Flags: uninsdeletevalue; Tasks: assoc_tar_xz

Root: HKA; Subkey: "Software\Classes\.xz"; ValueType: string; ValueName: ""; ValueData: "AnvilZip.tarxz"; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_tar_xz
Root: HKA; Subkey: "Software\Classes\.xz\OpenWithProgids"; ValueType: string; ValueName: "AnvilZip.tarxz"; ValueData: ""; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc_tar_xz
Root: HKA; Subkey: "Software\AnvilZip\Capabilities\FileAssociations"; ValueType: string; ValueName: ".xz"; ValueData: "AnvilZip.tarxz"; Flags: uninsdeletevalue; Tasks: assoc_tar_xz

; Cascading Explorer context menu for all files
Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZip"; ValueType: string; ValueName: "MUIVerb"; ValueData: "AnvilZip"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZip"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZip"; ValueType: string; ValueName: "SubCommands"; ValueData: ""; Flags: uninsdeletekey; Tasks: contextmenu

Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZip\shell\01open"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Open in AnvilZip"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZip\shell\01open"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZip\shell\01open\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --open ""%1"""; Flags: uninsdeletekey; Tasks: contextmenu

Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZip\shell\02extracthere"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Extract Here"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZip\shell\02extracthere"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZip\shell\02extracthere\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --extract-here ""%1"""; Flags: uninsdeletekey; Tasks: contextmenu

Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZip\shell\03extractto"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Extract to..."; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZip\shell\03extractto"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZip\shell\03extractto\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --extract-to ""%1"""; Flags: uninsdeletekey; Tasks: contextmenu

Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZip\shell\04add"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Add to archive..."; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZip\shell\04add"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\AnvilZip\shell\04add\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --add ""%1"""; Flags: uninsdeletekey; Tasks: contextmenu

; Cascading Explorer context menu for folders
Root: HKA; Subkey: "Software\Classes\Directory\shell\AnvilZip"; ValueType: string; ValueName: "MUIVerb"; ValueData: "AnvilZip"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\AnvilZip"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\AnvilZip"; ValueType: string; ValueName: "SubCommands"; ValueData: ""; Flags: uninsdeletekey; Tasks: contextmenu

Root: HKA; Subkey: "Software\Classes\Directory\shell\AnvilZip\shell\01open"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Open in AnvilZip"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\AnvilZip\shell\01open"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\AnvilZip\shell\01open\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --open ""%1"""; Flags: uninsdeletekey; Tasks: contextmenu

Root: HKA; Subkey: "Software\Classes\Directory\shell\AnvilZip\shell\02add"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Add to archive..."; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\AnvilZip\shell\02add"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\anvilzip.exe"",0"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\AnvilZip\shell\02add\command"; ValueType: string; ValueData: """{app}\anvilzip.exe"" --add ""%1"""; Flags: uninsdeletekey; Tasks: contextmenu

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
