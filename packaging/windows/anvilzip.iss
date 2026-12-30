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
WizardSizePercent=125,130
OutputBaseFilename=AnvilZip-Setup-x64

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
; Read by the first page. Listed first so solid compression can unpack them early.
Source: "setup-notes.txt"; Flags: dontcopy
Source: "..\..\LICENSE-MIT"; Flags: dontcopy
Source: "..\..\LICENSE-APACHE"; Flags: dontcopy
Source: "license-unrar.txt"; Flags: dontcopy
Source: "{#SourceDir}\anvilzip.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\anvilzip-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-MIT"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-APACHE"; DestDir: "{app}"; Flags: ignoreversion
Source: "license-unrar.txt"; DestDir: "{app}"; DestName: "LICENSE-UNRAR"; Flags: ignoreversion

[UninstallDelete]
; Written by Setup when the update checkbox is cleared.
Type: files; Name: "{app}\no-update-check"

[UninstallRun]
Filename: "{app}\anvilzip.exe"; Parameters: "--remove-integration"; Flags: runhidden; RunOnceId: "RemoveAnvilZipIntegration"

[Code]
const
  FORMAT_COUNT = 25;
  DEFAULT_FORMAT_COUNT = 8;
  FORMAT_COLUMNS = 3;
  MENU_COUNT = 7;
  REPOSITORY_URL = 'https://github.com/ferrumhq/anvilzip';
  // `AnvilZip` is the value name the integration engine writes under RegisteredApplications.
  DEFAULT_APPS_URI = 'ms-settings:defaultapps?registeredAppUser=AnvilZip';

var
  IsUpgrade: Boolean;
  IntegrationPage: TWizardPage;
  FinishPage: TWizardPage;
  FormatIds: array[0..24] of String;
  FormatLabels: array[0..24] of String;
  FormatChecks: array[0..24] of TNewCheckBox;
  MenuIds: array[0..6] of String;
  MenuLabels: array[0..6] of String;
  MenuSelected: array[0..6] of Boolean;
  DesktopCheck: TNewCheckBox;
  StartMenuCheck: TNewCheckBox;
  AddToPathCheck: TNewCheckBox;
  ContextMenuCheck: TNewCheckBox;
  UpdateCheck: TNewCheckBox;
  ContextMenuItemsButton: TNewButton;
  FinishTextLabel: TNewStaticText;
  DefaultAppsButton: TNewButton;
  // Selected types Windows will not hand over without the user's confirmation.
  PendingTypes: String;

function HasCmdSwitch(const Switch: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
  begin
    if CompareText(ParamStr(I), Switch) = 0 then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

procedure CreateGroupFrame(
  Parent: TWinControl;
  const Title: String;
  LeftPos, TopPos, BoxWidth, BoxHeight: Integer
);
var
  Bevel: TBevel;
  Header: TNewStaticText;
begin
  Bevel := TBevel.Create(WizardForm);
  Bevel.Parent := Parent;
  Bevel.Left := LeftPos;
  Bevel.Top := TopPos + ScaleY(7);
  Bevel.Width := BoxWidth;
  Bevel.Height := BoxHeight - ScaleY(7);
  Bevel.Shape := bsFrame;

  Header := TNewStaticText.Create(WizardForm);
  Header.Parent := Parent;
  Header.Caption := ' ' + Title + ' ';
  Header.Left := LeftPos + ScaleX(8);
  Header.Top := TopPos;
  Header.Font.Style := [fsBold];
end;

procedure SetFormat(Index: Integer; const Id, Caption: String);
begin
  FormatIds[Index] := Id;
  FormatLabels[Index] := Caption;
end;

procedure InitFormatData;
begin
  SetFormat(0, 'zip', 'ZIP');
  SetFormat(1, '7z', '7Z');
  SetFormat(2, 'rar', 'RAR');
  SetFormat(3, 'tar', 'TAR');
  SetFormat(4, 'tar_gz', 'GZ');
  SetFormat(5, 'tar_bz2', 'BZ2');
  SetFormat(6, 'tar_xz', 'XZ');
  SetFormat(7, 'tar_zst', 'ZST');
  SetFormat(8, 'jar', 'JAR');
  SetFormat(9, 'war', 'WAR');
  SetFormat(10, 'ear', 'EAR');
  SetFormat(11, 'apk', 'APK');
  SetFormat(12, 'aab', 'AAB');
  SetFormat(13, 'ipa', 'IPA');
  SetFormat(14, 'xpi', 'XPI');
  SetFormat(15, 'crx', 'CRX');
  SetFormat(16, 'whl', 'WHL');
  SetFormat(17, 'nupkg', 'NUPKG');
  SetFormat(18, 'vsix', 'VSIX');
  SetFormat(19, 'cbz', 'CBZ');
  SetFormat(20, 'cb7', 'CB7');
  SetFormat(21, 'cbr', 'CBR');
  SetFormat(22, 'pk3', 'PK3');
  SetFormat(23, 'pk4', 'PK4');
  SetFormat(24, 'love', 'LOVE');
end;

procedure InitContextMenuData;
begin
  MenuIds[0] := 'open';              MenuLabels[0] := 'Open in AnvilZip';     MenuSelected[0] := True;
  MenuIds[1] := 'extract_here';      MenuLabels[1] := 'Extract Here';         MenuSelected[1] := True;
  MenuIds[2] := 'extract_to_subdir'; MenuLabels[2] := 'Extract to subfolder'; MenuSelected[2] := True;
  MenuIds[3] := 'extract_to';        MenuLabels[3] := 'Extract to...';        MenuSelected[3] := True;
  MenuIds[4] := 'add';               MenuLabels[4] := 'Add to archive...';    MenuSelected[4] := True;
  MenuIds[5] := 'quick_zip';         MenuLabels[5] := 'Quick ZIP archive';    MenuSelected[5] := True;
  MenuIds[6] := 'test';              MenuLabels[6] := 'Test archive';         MenuSelected[6] := False;
end;

procedure ToggleAllFormatsClick(Sender: TObject);
var
  I: Integer;
  AllChecked: Boolean;
begin
  AllChecked := True;
  for I := 0 to FORMAT_COUNT - 1 do
  begin
    if not FormatChecks[I].Checked then
      AllChecked := False;
  end;
  for I := 0 to FORMAT_COUNT - 1 do
    FormatChecks[I].Checked := not AllChecked;
end;

procedure ContextMenuEnabledClick(Sender: TObject);
begin
  ContextMenuItemsButton.Enabled := ContextMenuCheck.Checked;
end;

procedure ShowContextMenuDialog(Sender: TObject);
var
  Form: TSetupForm;
  HintLabel: TNewStaticText;
  DialogChecks: array[0..6] of TNewCheckBox;
  OkButton, CancelButton: TNewButton;
  I: Integer;
begin
#if VER >= 0x06060000
  Form := CreateCustomForm(300, 268, False, False);
#else
  Form := CreateCustomForm;
  Form.ClientWidth := ScaleX(300);
  Form.ClientHeight := ScaleY(268);
#endif
  try
    Form.Caption := 'Context menu items';

    HintLabel := TNewStaticText.Create(Form);
    HintLabel.Parent := Form;
    HintLabel.Caption := 'Select items to include in the AnvilZip submenu:';
    HintLabel.Left := ScaleX(14);
    HintLabel.Top := ScaleY(12);

    for I := 0 to MENU_COUNT - 1 do
    begin
      DialogChecks[I] := TNewCheckBox.Create(Form);
      DialogChecks[I].Parent := Form;
      DialogChecks[I].Caption := MenuLabels[I];
      DialogChecks[I].Checked := MenuSelected[I];
      DialogChecks[I].Left := ScaleX(18);
      DialogChecks[I].Top := ScaleY(38 + I * 24);
      DialogChecks[I].Width := Form.ClientWidth - ScaleX(36);
      DialogChecks[I].Height := ScaleY(19);
    end;

    OkButton := TNewButton.Create(Form);
    OkButton.Parent := Form;
    OkButton.Caption := 'OK';
    OkButton.ModalResult := mrOk;
    OkButton.Default := True;
    OkButton.Width := ScaleX(75);
    OkButton.Height := ScaleY(24);
    OkButton.Top := Form.ClientHeight - ScaleY(36);
    OkButton.Left := Form.ClientWidth - ScaleX(170);

    CancelButton := TNewButton.Create(Form);
    CancelButton.Parent := Form;
    CancelButton.Caption := 'Cancel';
    CancelButton.ModalResult := mrCancel;
    CancelButton.Cancel := True;
    CancelButton.Width := ScaleX(75);
    CancelButton.Height := ScaleY(24);
    CancelButton.Top := OkButton.Top;
    CancelButton.Left := Form.ClientWidth - ScaleX(88);

#if VER >= 0x06060000
    Form.FlipAndCenterIfNeeded(True, WizardForm, False);
#else
    Form.FlipSizeAndCenterIfNeeded(True, WizardForm, False);
#endif

    if Form.ShowModal = mrOk then
    begin
      for I := 0 to MENU_COUNT - 1 do
        MenuSelected[I] := DialogChecks[I].Checked;
    end;
  finally
    Form.Free;
  end;
end;

function SelectedFormats: String;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to FORMAT_COUNT - 1 do
  begin
    if FormatChecks[I].Checked then
    begin
      if Result <> '' then
        Result := Result + ',';
      Result := Result + FormatIds[I];
    end;
  end;
  if Result = '' then
    Result := 'none';
end;

function BuildApplyIntegrationParams(KeepOtherApps: Boolean): String;
var
  I: Integer;
  MenuCsv: String;
begin
  MenuCsv := '';
  if ContextMenuCheck.Checked then
  begin
    for I := 0 to MENU_COUNT - 1 do
    begin
      if MenuSelected[I] then
      begin
        if MenuCsv <> '' then
          MenuCsv := MenuCsv + ',';
        MenuCsv := MenuCsv + MenuIds[I];
      end;
    end;
  end;
  if MenuCsv = '' then
    MenuCsv := 'none';

  Result := '--apply-integration --formats ' + SelectedFormats;
  if KeepOtherApps then
    Result := Result + ' --keep-foreign-defaults';
  if DesktopCheck.Checked then
    Result := Result + ' --desktop-shortcut';
  if StartMenuCheck.Checked then
    Result := Result + ' --start-menu-shortcut';
  if AddToPathCheck.Checked then
    Result := Result + ' --add-to-path';
  Result := Result + ' --context-menu ' + MenuCsv;
end;

function RunAnvilZip(const Params: String; var ResultCode: Integer): Boolean;
begin
  ResultCode := -1;
  Result :=
    ExecAsOriginalUser(
      ExpandConstant('{app}\anvilzip.exe'),
      Params,
      '',
      SW_HIDE,
      ewWaitUntilTerminated,
      ResultCode
    ) and (ResultCode = 0);
end;

// Each report line is `extension<TAB>app`, one per selected type AnvilZip does not open. The app
// is empty when no other app is set up for the type.
function ListUnownedTypes(var Lines: TArrayOfString): Boolean;
var
  ReportPath: String;
  ResultCode: Integer;
begin
  ReportPath := ExpandConstant('{tmp}\unowned-types.txt');
  DeleteFile(ReportPath);
  Result :=
    RunAnvilZip('--list-unowned-types ' + SelectedFormats + ' "' + ReportPath + '"', ResultCode)
    and LoadStringsFromFile(ReportPath, Lines);
end;

function ParseUnownedType(const Line: String; var Extension, AppName: String): Boolean;
var
  Separator: Integer;
begin
  Separator := Pos(#9, Line);
  Result := Separator > 0;
  if Result then
  begin
    Extension := Copy(Line, 1, Separator - 1);
    AppName := Copy(Line, Separator + 1, Length(Line));
  end;
end;

function AppendItem(const List, Item: String): String;
begin
  if List = '' then
    Result := Item
  else
    Result := List + ', ' + Item;
end;

// One `app: extensions` line for every app that is set up for a selected type.
function SummarizeHolders(const Lines: TArrayOfString): String;
var
  I, J, Count: Integer;
  Extension, AppName: String;
  Apps, Extensions: TArrayOfString;
begin
  Count := 0;
  SetArrayLength(Apps, GetArrayLength(Lines));
  SetArrayLength(Extensions, GetArrayLength(Lines));
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    if ParseUnownedType(Lines[I], Extension, AppName) and (AppName <> '') then
    begin
      J := 0;
      while (J < Count) and (CompareText(Apps[J], AppName) <> 0) do
        J := J + 1;
      if J = Count then
      begin
        Apps[J] := AppName;
        Extensions[J] := '';
        Count := Count + 1;
      end;
      Extensions[J] := AppendItem(Extensions[J], Extension);
    end;
  end;

  Result := '';
  for J := 0 to Count - 1 do
    Result := Result + Apps[J] + ':  ' + Extensions[J] + #13#10;
end;

// Other apps keep their types unless the user agrees to replace them.
function AskToKeepOtherApps: Boolean;
var
  Lines: TArrayOfString;
  Summary: String;
begin
  Result := False;
  if SelectedFormats = 'none' then
    Exit;

  if not ListUnownedTypes(Lines) then
  begin
    MsgBox(
      'Setup could not check which apps are set up for these types, so it leaves them unchanged.',
      mbInformation,
      MB_OK
    );
    Result := True;
    Exit;
  end;

  Summary := SummarizeHolders(Lines);
  if Summary = '' then
    Exit;

  Result := MsgBox(
    'Other apps are already set up for some of the selected types:' + #13#10#13#10 +
    Summary + #13#10 +
    'Replace them with AnvilZip?' + #13#10#13#10 +
    'No keeps those apps. Everything else you selected still applies.',
    mbConfirmation,
    MB_YESNO or MB_DEFBUTTON2
  ) <> IDYES;
end;

// The types still not opened by AnvilZip once integration is applied, shortened for one screen.
function ListPendingTypes(KeptOtherApps: Boolean): String;
var
  Lines: TArrayOfString;
  I, Count, Shown: Integer;
  Extension, AppName: String;
begin
  Result := '';
  if (SelectedFormats = 'none') or not ListUnownedTypes(Lines) then
    Exit;

  Count := 0;
  Shown := 0;
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    if ParseUnownedType(Lines[I], Extension, AppName) then
    begin
      if not (KeptOtherApps and (AppName <> '')) then
      begin
        Count := Count + 1;
        if Shown < 8 then
        begin
          Result := AppendItem(Result, Extension);
          Shown := Shown + 1;
        end;
      end;
    end;
  end;
  if Count > Shown then
    Result := Result + ' and ' + IntToStr(Count - Shown) + ' more';
end;

procedure CreateIntegrationPage;
var
  SurfaceW, SurfaceH, Gap, LeftW, RightLeft, RightW: Integer;
  InfoH, InfoTop, MainH, ColW, RowH, Rows, ShellTop, I: Integer;
  ToggleAllButton: TNewButton;
  InfoBevel: TBevel;
  InfoLabel: TNewStaticText;
begin
  IntegrationPage := CreateCustomPage(
    wpInstalling,
    'AnvilZip Setup',
    'Configure file associations, shortcuts, and Explorer context menu integration.'
  );

  SurfaceW := IntegrationPage.SurfaceWidth;
  SurfaceH := IntegrationPage.SurfaceHeight;
  Gap := ScaleX(12);
  LeftW := (SurfaceW - Gap) * 49 div 100;
  RightLeft := LeftW + Gap;
  RightW := SurfaceW - RightLeft;
  InfoH := ScaleY(76);
  InfoTop := SurfaceH - InfoH;
  MainH := InfoTop - ScaleY(8);

  CreateGroupFrame(IntegrationPage.Surface, 'Associate AnvilZip with', 0, 0, LeftW, MainH);

  ColW := (LeftW - ScaleX(16)) div FORMAT_COLUMNS;
  Rows := (FORMAT_COUNT + FORMAT_COLUMNS - 1) div FORMAT_COLUMNS;
  RowH := (MainH - ScaleY(62)) div Rows;
  for I := 0 to FORMAT_COUNT - 1 do
  begin
    FormatChecks[I] := TNewCheckBox.Create(WizardForm);
    FormatChecks[I].Parent := IntegrationPage.Surface;
    FormatChecks[I].Caption := FormatLabels[I];
    FormatChecks[I].Checked := I < DEFAULT_FORMAT_COUNT;
    FormatChecks[I].Left := ScaleX(10) + (I div Rows) * ColW;
    FormatChecks[I].Top := ScaleY(22) + (I mod Rows) * RowH;
    FormatChecks[I].Width := ColW - ScaleX(4);
    FormatChecks[I].Height := ScaleY(19);
  end;

  ToggleAllButton := TNewButton.Create(WizardForm);
  ToggleAllButton.Parent := IntegrationPage.Surface;
  ToggleAllButton.Caption := 'Toggle all';
  ToggleAllButton.Left := ScaleX(12);
  ToggleAllButton.Top := MainH - ScaleY(34);
  ToggleAllButton.Width := ScaleX(96);
  ToggleAllButton.Height := ScaleY(24);
  ToggleAllButton.OnClick := @ToggleAllFormatsClick;

  CreateGroupFrame(IntegrationPage.Surface, 'Interface', RightLeft, 0, RightW, ScaleY(129));

  DesktopCheck := TNewCheckBox.Create(WizardForm);
  DesktopCheck.Parent := IntegrationPage.Surface;
  DesktopCheck.Caption := 'Add AnvilZip to Desktop';
  DesktopCheck.Checked := False;
  DesktopCheck.Left := RightLeft + ScaleX(12);
  DesktopCheck.Top := ScaleY(24);
  DesktopCheck.Width := RightW - ScaleX(24);
  DesktopCheck.Height := ScaleY(19);

  StartMenuCheck := TNewCheckBox.Create(WizardForm);
  StartMenuCheck.Parent := IntegrationPage.Surface;
  StartMenuCheck.Caption := 'Add AnvilZip to Start Menu';
  StartMenuCheck.Checked := True;
  StartMenuCheck.Left := RightLeft + ScaleX(12);
  StartMenuCheck.Top := ScaleY(49);
  StartMenuCheck.Width := RightW - ScaleX(24);
  StartMenuCheck.Height := ScaleY(19);

  AddToPathCheck := TNewCheckBox.Create(WizardForm);
  AddToPathCheck.Parent := IntegrationPage.Surface;
  AddToPathCheck.Caption := 'Add AnvilZip to user PATH';
  AddToPathCheck.Checked := False;
  AddToPathCheck.Left := RightLeft + ScaleX(12);
  AddToPathCheck.Top := ScaleY(74);
  AddToPathCheck.Width := RightW - ScaleX(24);
  AddToPathCheck.Height := ScaleY(19);

  UpdateCheck := TNewCheckBox.Create(WizardForm);
  UpdateCheck.Parent := IntegrationPage.Surface;
  UpdateCheck.Caption := 'Check for updates once a day';
  UpdateCheck.Checked := True;
  UpdateCheck.Left := RightLeft + ScaleX(12);
  UpdateCheck.Top := ScaleY(99);
  UpdateCheck.Width := RightW - ScaleX(24);
  UpdateCheck.Height := ScaleY(19);

  ShellTop := ScaleY(137);
  CreateGroupFrame(
    IntegrationPage.Surface,
    'Shell integration',
    RightLeft,
    ShellTop,
    RightW,
    MainH - ShellTop
  );

  ContextMenuCheck := TNewCheckBox.Create(WizardForm);
  ContextMenuCheck.Parent := IntegrationPage.Surface;
  ContextMenuCheck.Caption := 'Integrate AnvilZip into Explorer context menu';
  ContextMenuCheck.Checked := True;
  ContextMenuCheck.Left := RightLeft + ScaleX(12);
  ContextMenuCheck.Top := ShellTop + ScaleY(24);
  ContextMenuCheck.Width := RightW - ScaleX(24);
  ContextMenuCheck.Height := ScaleY(19);
  ContextMenuCheck.OnClick := @ContextMenuEnabledClick;

  ContextMenuItemsButton := TNewButton.Create(WizardForm);
  ContextMenuItemsButton.Parent := IntegrationPage.Surface;
  ContextMenuItemsButton.Caption := 'Context menu items...';
  ContextMenuItemsButton.Left := RightLeft + ScaleX(12);
  ContextMenuItemsButton.Top := MainH - ScaleY(34);
  ContextMenuItemsButton.Width := ScaleX(148);
  ContextMenuItemsButton.Height := ScaleY(24);
  ContextMenuItemsButton.OnClick := @ShowContextMenuDialog;

  InfoBevel := TBevel.Create(WizardForm);
  InfoBevel.Parent := IntegrationPage.Surface;
  InfoBevel.Left := 0;
  InfoBevel.Top := InfoTop;
  InfoBevel.Width := SurfaceW;
  InfoBevel.Height := InfoH;
  InfoBevel.Shape := bsFrame;

  InfoLabel := TNewStaticText.Create(WizardForm);
  InfoLabel.Parent := IntegrationPage.Surface;
  InfoLabel.AutoSize := False;
  InfoLabel.WordWrap := True;
  InfoLabel.Left := ScaleX(10);
  InfoLabel.Top := InfoTop + ScaleY(8);
  InfoLabel.Width := SurfaceW - ScaleX(20);
  InfoLabel.Height := InfoH - ScaleY(14);
  InfoLabel.Caption :=
    'These options integrate AnvilZip with Windows for your account, without admin rights. ' +
    'Select the archive types AnvilZip opens by default; if another app opens one of them now, ' +
    'Setup asks before changing anything. "Interface" adds shortcuts, "Shell integration" adds ' +
    'commands to the Explorer context menu. All of this can be changed later in ' +
    'Settings -> Integration.';
end;

// The program checks for updates unless this file sits beside it. Settings can override it.
procedure SaveUpdateChoice;
var
  Marker: String;
begin
  Marker := ExpandConstant('{app}\no-update-check');
  if UpdateCheck.Checked then
    DeleteFile(Marker)
  else if not SaveStringToFile(Marker, '', False) then
    Log('Could not write ' + Marker);
end;

procedure OpenTarget(const Target, Params: String);
var
  ErrorCode: Integer;
begin
  if not ShellExecAsOriginalUser('open', Target, Params, '', SW_SHOWNORMAL, ewNoWait, ErrorCode) then
    MsgBox(SysErrorMessage(ErrorCode), mbError, MB_OK);
end;

procedure LaunchAppClick(Sender: TObject);
begin
  OpenTarget(ExpandConstant('{app}\anvilzip.exe'), '');
  WizardForm.NextButton.OnClick(WizardForm.NextButton);
end;

procedure SourceCodeClick(Sender: TObject);
begin
  OpenTarget(REPOSITORY_URL, '');
end;

procedure DefaultAppsClick(Sender: TObject);
begin
  OpenTarget(DEFAULT_APPS_URI, '');
end;

procedure AddFrame(Top, Height: Integer);
var
  Bevel: TBevel;
begin
  Bevel := TBevel.Create(WizardForm);
  Bevel.Parent := FinishPage.Surface;
  Bevel.Left := 0;
  Bevel.Top := Top;
  Bevel.Width := FinishPage.SurfaceWidth;
  Bevel.Height := Height;
  Bevel.Shape := bsFrame;
end;

function AddFinishButton(const Caption: String; Column, Top: Integer): TNewButton;
var
  Gap: Integer;
begin
  Gap := ScaleX(6);
  Result := TNewButton.Create(WizardForm);
  Result.Parent := FinishPage.Surface;
  Result.Caption := Caption;
  Result.Width := (FinishPage.SurfaceWidth - 2 * Gap) div 3;
  Result.Left := Column * (Result.Width + Gap);
  Result.Top := Top;
  Result.Height := ScaleY(26);
end;

procedure CreateFinishPage;
var
  TextH, DefaultsTop, GridTop, ThanksTop, ThanksH: Integer;
  ThanksLabel: TNewStaticText;
  SourceButton, RunButton: TNewButton;
begin
  FinishPage := CreateCustomPage(
    IntegrationPage.ID,
    'AnvilZip Setup',
    'AnvilZip has been installed on your computer.'
  );

  ThanksH := ScaleY(44);
  ThanksTop := FinishPage.SurfaceHeight - ThanksH;
  GridTop := ThanksTop - ScaleY(36);
  DefaultsTop := GridTop - ScaleY(34);
  TextH := DefaultsTop - ScaleY(8);

  AddFrame(0, TextH);
  FinishTextLabel := TNewStaticText.Create(WizardForm);
  FinishTextLabel.Parent := FinishPage.Surface;
  FinishTextLabel.AutoSize := False;
  FinishTextLabel.WordWrap := True;
  FinishTextLabel.Left := ScaleX(14);
  FinishTextLabel.Top := ScaleY(12);
  FinishTextLabel.Width := FinishPage.SurfaceWidth - ScaleX(28);
  FinishTextLabel.Height := TextH - ScaleY(18);

  DefaultAppsButton := AddFinishButton('Set defaults in Windows...', 1, DefaultsTop);
  DefaultAppsButton.OnClick := @DefaultAppsClick;

  SourceButton := AddFinishButton('Source code', 0, GridTop);
  SourceButton.OnClick := @SourceCodeClick;
  RunButton := AddFinishButton('Run AnvilZip', 1, GridTop);
  RunButton.OnClick := @LaunchAppClick;
  { This row holds two buttons, so each takes half of the width instead of a third. }
  SourceButton.Width := (FinishPage.SurfaceWidth - ScaleX(6)) div 2;
  RunButton.Width := SourceButton.Width;
  RunButton.Left := FinishPage.SurfaceWidth - RunButton.Width;

  AddFrame(ThanksTop, ThanksH);
  ThanksLabel := TNewStaticText.Create(WizardForm);
  ThanksLabel.Parent := FinishPage.Surface;
  ThanksLabel.Caption := 'Thank you for choosing AnvilZip!';
  ThanksLabel.Font.Style := [fsBold];
  ThanksLabel.Left := (FinishPage.SurfaceWidth - ThanksLabel.Width) div 2;
  ThanksLabel.Top := ThanksTop + (ThanksH - ThanksLabel.Height) div 2;
end;

procedure ShowFinishText;
var
  Text: String;
begin
  Text := 'AnvilZip has been installed to:' + #13#10 + ExpandConstant('{app}') + #13#10#13#10;
  if PendingTypes <> '' then
    Text := Text +
      'Windows lets only you choose the default app for ' + PendingTypes + '. Press ' +
      '"Set defaults in Windows..." and pick AnvilZip, or pick it with "Always" the next time ' +
      'you open such a file.' + #13#10#13#10;
  Text := Text +
    'To change these options later, start AnvilZip and open Settings -> Integration.' + #13#10#13#10 +
    'AnvilZip is free and open source, licensed under MIT OR Apache-2.0.';
  FinishTextLabel.Caption := Text;
  DefaultAppsButton.Visible := PendingTypes <> '';
end;

function ReadTemporaryText(const FileName: String): String;
var
  Lines: TArrayOfString;
  I: Integer;
begin
  Result := '';
  ExtractTemporaryFile(FileName);
  if not LoadStringsFromFile(ExpandConstant('{tmp}\') + FileName, Lines) then
  begin
    Log('Could not read ' + FileName);
    Exit;
  end;
  for I := 0 to GetArrayLength(Lines) - 1 do
    Result := Result + Lines[I] + #13#10;
end;

procedure ConfigureSelectDirPage;
var
  LicenseMemo: TNewMemo;
  RightEdge: Integer;
begin
  WizardForm.SelectDirBitmapImage.Visible := False;
  WizardForm.SelectDirBrowseLabel.Visible := False;

  WizardForm.SelectDirLabel.Left := 0;
  WizardForm.SelectDirLabel.Top := ScaleY(4);
  WizardForm.SelectDirLabel.Height := ScaleY(16);
  WizardForm.SelectDirLabel.Caption := 'Destination folder:';

  WizardForm.DirEdit.Left := 0;
  WizardForm.DirEdit.Top := WizardForm.SelectDirLabel.Top + WizardForm.SelectDirLabel.Height + ScaleY(6);
  WizardForm.DirBrowseButton.Top := WizardForm.DirEdit.Top - ScaleY(1);
  RightEdge := WizardForm.DirBrowseButton.Left + WizardForm.DirBrowseButton.Width;

  LicenseMemo := TNewMemo.Create(WizardForm);
  LicenseMemo.Parent := WizardForm.SelectDirPage;
  LicenseMemo.Left := 0;
  LicenseMemo.Top := WizardForm.DirEdit.Top + WizardForm.DirEdit.Height + ScaleY(14);
  LicenseMemo.Width := RightEdge;
  LicenseMemo.Height := WizardForm.DiskSpaceLabel.Top - LicenseMemo.Top - ScaleY(10);
  LicenseMemo.ReadOnly := True;
  LicenseMemo.ScrollBars := ssVertical;
  LicenseMemo.WordWrap := True;
  LicenseMemo.Anchors := [akLeft, akTop, akRight, akBottom];
  // Assigning the whole text keeps the view at the first line.
  LicenseMemo.Text :=
    ReadTemporaryText('setup-notes.txt') + #13#10 +
    ReadTemporaryText('LICENSE-MIT') + #13#10 +
    ReadTemporaryText('LICENSE-APACHE') + #13#10 +
    ReadTemporaryText('license-unrar.txt');
end;

procedure InitializeWizard;
begin
  InitFormatData;
  InitContextMenuData;
  ConfigureSelectDirPage;
  CreateIntegrationPage;
  CreateFinishPage;
end;

// Runs before Setup overwrites the uninstall entry. An upgrade in place keeps the
// user's integration choices; a different folder counts as a fresh install.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  PreviousPath: String;
begin
  Result := '';
  IsUpgrade :=
    RegQueryStringValue(
      HKA,
      'Software\Microsoft\Windows\CurrentVersion\Uninstall\{7B6F8C91-3D4A-4B2E-9F51-6E8A2C1D4B30}_is1',
      'Inno Setup: App Path',
      PreviousPath
    ) and
    (CompareText(RemoveBackslashUnlessRoot(PreviousPath), RemoveBackslashUnlessRoot(ExpandConstant('{app}'))) = 0);
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := IsUpgrade and (PageID = IntegrationPage.ID);
  if WizardSilent then
  begin
    if (PageID = IntegrationPage.ID) or (PageID = FinishPage.ID) then
      Result := True;
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = wpSelectDir then
  begin
    WizardForm.NextButton.Caption := 'Install';
    WizardForm.BackButton.Visible := False;
    WizardForm.CancelButton.Visible := True;
  end
  else if CurPageID = IntegrationPage.ID then
  begin
    WizardForm.NextButton.Caption := 'OK';
    WizardForm.BackButton.Visible := False;
    WizardForm.CancelButton.Visible := False;
  end
  else if CurPageID = FinishPage.ID then
  begin
    ShowFinishText;
    WizardForm.NextButton.Caption := 'Done';
    WizardForm.BackButton.Visible := False;
    WizardForm.CancelButton.Visible := False;
  end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  KeepOtherApps: Boolean;
  ResultCode: Integer;
begin
  Result := True;
  if CurPageID = IntegrationPage.ID then
  begin
    SaveUpdateChoice;
    KeepOtherApps := AskToKeepOtherApps;
    if RunAnvilZip(BuildApplyIntegrationParams(KeepOtherApps), ResultCode) then
      PendingTypes := ListPendingTypes(KeepOtherApps)
    else if MsgBox(
      'AnvilZip could not apply Windows integration (exit code ' + IntToStr(ResultCode) + ').' + #13#10 +
      'Click Yes to retry, or No to continue without applying integration.',
      mbError,
      MB_YESNO
    ) = IDYES then
      Result := False;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if (CurStep = ssPostInstall) and WizardSilent then
  begin
    if not IsUpgrade and not HasCmdSwitch('/NOINTEGRATION') then
    begin
      // Nobody can be asked here, so types other apps open stay with them.
      if not RunAnvilZip('--apply-integration --defaults --keep-foreign-defaults', ResultCode) then
        Log('AnvilZip integration failed with exit code ' + IntToStr(ResultCode));
    end;
  end;
end;
