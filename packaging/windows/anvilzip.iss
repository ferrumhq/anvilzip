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
WizardSizePercent=125,120
OutputBaseFilename=AnvilZip-Setup-x64

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#SourceDir}\anvilzip.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\anvilzip-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-MIT"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-APACHE"; DestDir: "{app}"; Flags: ignoreversion

[UninstallRun]
Filename: "{app}\anvilzip.exe"; Parameters: "--remove-integration"; Flags: runhidden; RunOnceId: "RemoveAnvilZipIntegration"

[Code]
const
  FORMAT_COUNT = 8;
  EXTRA_COUNT = 17;
  MENU_COUNT = 7;

var
  IsUpgrade: Boolean;
  IntegrationPage: TWizardPage;
  FinishPage: TWizardPage;
  FormatIds: array[0..7] of String;
  FormatLabels: array[0..7] of String;
  FormatDefaults: array[0..7] of Boolean;
  FormatChecks: array[0..7] of TNewCheckBox;
  ExtraIds: array[0..16] of String;
  ExtraSelected: array[0..16] of Boolean;
  MenuIds: array[0..6] of String;
  MenuLabels: array[0..6] of String;
  MenuSelected: array[0..6] of Boolean;
  DesktopCheck: TNewCheckBox;
  StartMenuCheck: TNewCheckBox;
  AddToPathCheck: TNewCheckBox;
  ContextMenuCheck: TNewCheckBox;
  ContextMenuItemsButton: TNewButton;
  FinishPathLabel: TNewStaticText;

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

procedure InitFormatData;
begin
  FormatIds[0] := 'zip';        FormatLabels[0] := 'ZIP';             FormatDefaults[0] := True;
  FormatIds[1] := '7z';         FormatLabels[1] := '7Z';              FormatDefaults[1] := True;
  FormatIds[2] := 'rar';        FormatLabels[2] := 'RAR';             FormatDefaults[2] := True;
  FormatIds[3] := 'tar_zst';    FormatLabels[3] := 'TAR.ZST / ZST';   FormatDefaults[3] := True;
  FormatIds[4] := 'tar_gz';     FormatLabels[4] := 'TAR.GZ / GZ';     FormatDefaults[4] := True;
  FormatIds[5] := 'tar_xz';     FormatLabels[5] := 'TAR.XZ / XZ';     FormatDefaults[5] := True;
  FormatIds[6] := 'tar_bz2';    FormatLabels[6] := 'TAR.BZ2 / BZ2';   FormatDefaults[6] := True;
  FormatIds[7] := 'tar';        FormatLabels[7] := 'TAR';             FormatDefaults[7] := True;
end;

procedure InitExtraFormatData;
var
  I: Integer;
begin
  ExtraIds[0] := 'jar';
  ExtraIds[1] := 'war';
  ExtraIds[2] := 'ear';
  ExtraIds[3] := 'apk';
  ExtraIds[4] := 'aab';
  ExtraIds[5] := 'ipa';
  ExtraIds[6] := 'xpi';
  ExtraIds[7] := 'crx';
  ExtraIds[8] := 'whl';
  ExtraIds[9] := 'nupkg';
  ExtraIds[10] := 'vsix';
  ExtraIds[11] := 'cbz';
  ExtraIds[12] := 'cb7';
  ExtraIds[13] := 'cbr';
  ExtraIds[14] := 'pk3';
  ExtraIds[15] := 'pk4';
  ExtraIds[16] := 'love';
  for I := 0 to EXTRA_COUNT - 1 do
    ExtraSelected[I] := False;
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
    begin
      AllChecked := False;
      Break;
    end;
  end;
  for I := 0 to EXTRA_COUNT - 1 do
  begin
    if not ExtraSelected[I] then
      AllChecked := False;
  end;
  for I := 0 to FORMAT_COUNT - 1 do
    FormatChecks[I].Checked := not AllChecked;
  for I := 0 to EXTRA_COUNT - 1 do
    ExtraSelected[I] := not AllChecked;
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

procedure ShowOtherFormatsDialog(Sender: TObject);
var
  Form: TSetupForm;
  HintLabel: TNewStaticText;
  DialogChecks: array[0..16] of TNewCheckBox;
  OkButton, CancelButton: TNewButton;
  ColW, I: Integer;
begin
#if VER >= 0x06060000
  Form := CreateCustomForm(300, 232, False, False);
#else
  Form := CreateCustomForm;
  Form.ClientWidth := ScaleX(300);
  Form.ClientHeight := ScaleY(232);
#endif
  try
    Form.Caption := 'Other formats';

    HintLabel := TNewStaticText.Create(Form);
    HintLabel.Parent := Form;
    HintLabel.Caption := 'Select more file types to open with AnvilZip:';
    HintLabel.Left := ScaleX(14);
    HintLabel.Top := ScaleY(12);

    ColW := (Form.ClientWidth - ScaleX(36)) div 3;
    for I := 0 to EXTRA_COUNT - 1 do
    begin
      DialogChecks[I] := TNewCheckBox.Create(Form);
      DialogChecks[I].Parent := Form;
      DialogChecks[I].Caption := '.' + ExtraIds[I];
      DialogChecks[I].Checked := ExtraSelected[I];
      DialogChecks[I].Left := ScaleX(18) + (I mod 3) * ColW;
      DialogChecks[I].Top := ScaleY(38 + (I div 3) * 24);
      DialogChecks[I].Width := ColW;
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
      for I := 0 to EXTRA_COUNT - 1 do
        ExtraSelected[I] := DialogChecks[I].Checked;
    end;
  finally
    Form.Free;
  end;
end;

function BuildApplyIntegrationParams: String;
var
  I: Integer;
  FormatsCsv, MenuCsv: String;
begin
  FormatsCsv := '';
  for I := 0 to FORMAT_COUNT - 1 do
  begin
    if FormatChecks[I].Checked then
    begin
      if FormatsCsv <> '' then
        FormatsCsv := FormatsCsv + ',';
      FormatsCsv := FormatsCsv + FormatIds[I];
    end;
  end;
  for I := 0 to EXTRA_COUNT - 1 do
  begin
    if ExtraSelected[I] then
    begin
      if FormatsCsv <> '' then
        FormatsCsv := FormatsCsv + ',';
      FormatsCsv := FormatsCsv + ExtraIds[I];
    end;
  end;
  if FormatsCsv = '' then
    FormatsCsv := 'none';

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

  Result := '--apply-integration --formats ' + FormatsCsv;
  if DesktopCheck.Checked then
    Result := Result + ' --desktop-shortcut';
  if StartMenuCheck.Checked then
    Result := Result + ' --start-menu-shortcut';
  if AddToPathCheck.Checked then
    Result := Result + ' --add-to-path';
  Result := Result + ' --context-menu ' + MenuCsv;
end;

procedure CreateIntegrationPage;
var
  SurfaceW, SurfaceH, Gap, LeftW, RightLeft, RightW: Integer;
  InfoH, InfoTop, MainH, ColGap, ColW, ShellTop, I, Col, Row: Integer;
  ToggleAllButton, OtherFormatsButton: TNewButton;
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
  InfoH := ScaleY(46);
  InfoTop := SurfaceH - InfoH;
  MainH := InfoTop - ScaleY(8);

  CreateGroupFrame(IntegrationPage.Surface, 'Associate AnvilZip with', 0, 0, LeftW, MainH);

  ColGap := ScaleX(8);
  ColW := (LeftW - ScaleX(24) - ColGap) div 2;
  for I := 0 to FORMAT_COUNT - 1 do
  begin
    FormatChecks[I] := TNewCheckBox.Create(WizardForm);
    FormatChecks[I].Parent := IntegrationPage.Surface;
    FormatChecks[I].Caption := FormatLabels[I];
    FormatChecks[I].Checked := FormatDefaults[I];
    FormatChecks[I].Height := ScaleY(19);
    Col := I mod 2;
    Row := I div 2;
    FormatChecks[I].Left := ScaleX(12) + Col * (ColW + ColGap);
    FormatChecks[I].Top := ScaleY(24 + Row * 25);
    FormatChecks[I].Width := ColW;
  end;

  OtherFormatsButton := TNewButton.Create(WizardForm);
  OtherFormatsButton.Parent := IntegrationPage.Surface;
  OtherFormatsButton.Caption := 'Other formats...';
  OtherFormatsButton.Left := ScaleX(12);
  OtherFormatsButton.Top := ScaleY(24 + 4 * 25);
  OtherFormatsButton.Width := ScaleX(120);
  OtherFormatsButton.Height := ScaleY(23);
  OtherFormatsButton.OnClick := @ShowOtherFormatsDialog;

  ToggleAllButton := TNewButton.Create(WizardForm);
  ToggleAllButton.Parent := IntegrationPage.Surface;
  ToggleAllButton.Caption := 'Toggle all';
  ToggleAllButton.Left := ScaleX(12);
  ToggleAllButton.Top := MainH - ScaleY(34);
  ToggleAllButton.Width := ScaleX(96);
  ToggleAllButton.Height := ScaleY(24);
  ToggleAllButton.OnClick := @ToggleAllFormatsClick;

  CreateGroupFrame(IntegrationPage.Surface, 'Interface', RightLeft, 0, RightW, ScaleY(104));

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

  ShellTop := ScaleY(112);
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
    'Applies per-user in HKCU without admin rights. You can change these options anytime in AnvilZip -> Settings -> Integration.';
end;

procedure LaunchAppClick(Sender: TObject);
var
  ErrorCode: Integer;
begin
  ShellExecAsOriginalUser(
    'open',
    ExpandConstant('{app}\anvilzip.exe'),
    '',
    ExpandConstant('{app}'),
    SW_SHOWNORMAL,
    ewNoWait,
    ErrorCode
  );
  WizardForm.NextButton.OnClick(WizardForm.NextButton);
end;

procedure OpenFolderClick(Sender: TObject);
var
  ErrorCode: Integer;
begin
  ShellExecAsOriginalUser('open', ExpandConstant('{app}'), '', '', SW_SHOWNORMAL, ewNoWait, ErrorCode);
end;

procedure OpenGitHubClick(Sender: TObject);
var
  ErrorCode: Integer;
begin
  ShellExecAsOriginalUser(
    'open',
    'https://github.com/ferrumhq/anvilzip',
    '',
    '',
    SW_SHOWNORMAL,
    ewNoWait,
    ErrorCode
  );
end;

procedure CreateFinishPage;
var
  SurfaceW, CardH, BtnTop: Integer;
  CardBevel: TBevel;
  Win11HintLabel, SettingsNoteLabel: TNewStaticText;
  LaunchBtn, FolderBtn, GitHubBtn: TNewButton;
begin
  FinishPage := CreateCustomPage(
    IntegrationPage.ID,
    'AnvilZip Setup',
    'AnvilZip has been installed on your computer.'
  );

  SurfaceW := FinishPage.SurfaceWidth;
  CardH := ScaleY(172);

  CardBevel := TBevel.Create(WizardForm);
  CardBevel.Parent := FinishPage.Surface;
  CardBevel.Left := 0;
  CardBevel.Top := ScaleY(4);
  CardBevel.Width := SurfaceW;
  CardBevel.Height := CardH;
  CardBevel.Shape := bsFrame;

  FinishPathLabel := TNewStaticText.Create(WizardForm);
  FinishPathLabel.Parent := FinishPage.Surface;
  FinishPathLabel.AutoSize := False;
  FinishPathLabel.WordWrap := True;
  FinishPathLabel.Font.Style := [fsBold];
  FinishPathLabel.Left := ScaleX(14);
  FinishPathLabel.Top := ScaleY(18);
  FinishPathLabel.Width := SurfaceW - ScaleX(28);
  FinishPathLabel.Height := ScaleY(42);

  Win11HintLabel := TNewStaticText.Create(WizardForm);
  Win11HintLabel.Parent := FinishPage.Surface;
  Win11HintLabel.AutoSize := False;
  Win11HintLabel.WordWrap := True;
  Win11HintLabel.Left := ScaleX(14);
  Win11HintLabel.Top := ScaleY(72);
  Win11HintLabel.Width := SurfaceW - ScaleX(28);
  Win11HintLabel.Height := ScaleY(44);
  Win11HintLabel.Caption :=
    'On Windows 11, right-click an archive and choose Open with -> Choose another app -> Always to finalize default file associations.';

  SettingsNoteLabel := TNewStaticText.Create(WizardForm);
  SettingsNoteLabel.Parent := FinishPage.Surface;
  SettingsNoteLabel.AutoSize := False;
  SettingsNoteLabel.WordWrap := True;
  SettingsNoteLabel.Left := ScaleX(14);
  SettingsNoteLabel.Top := ScaleY(128);
  SettingsNoteLabel.Width := SurfaceW - ScaleX(28);
  SettingsNoteLabel.Height := ScaleY(34);
  SettingsNoteLabel.Caption :=
    'You can adjust integration settings anytime in Settings -> Integration.';

  BtnTop := CardH + ScaleY(20);

  LaunchBtn := TNewButton.Create(WizardForm);
  LaunchBtn.Parent := FinishPage.Surface;
  LaunchBtn.Caption := 'Launch AnvilZip';
  LaunchBtn.Left := 0;
  LaunchBtn.Top := BtnTop;
  LaunchBtn.Width := ScaleX(126);
  LaunchBtn.Height := ScaleY(28);
  LaunchBtn.OnClick := @LaunchAppClick;

  FolderBtn := TNewButton.Create(WizardForm);
  FolderBtn.Parent := FinishPage.Surface;
  FolderBtn.Caption := 'Open folder';
  FolderBtn.Left := LaunchBtn.Left + LaunchBtn.Width + ScaleX(10);
  FolderBtn.Top := BtnTop;
  FolderBtn.Width := ScaleX(110);
  FolderBtn.Height := ScaleY(28);
  FolderBtn.OnClick := @OpenFolderClick;

  GitHubBtn := TNewButton.Create(WizardForm);
  GitHubBtn.Parent := FinishPage.Surface;
  GitHubBtn.Caption := 'GitHub';
  GitHubBtn.Left := FolderBtn.Left + FolderBtn.Width + ScaleX(10);
  GitHubBtn.Top := BtnTop;
  GitHubBtn.Width := ScaleX(96);
  GitHubBtn.Height := ScaleY(28);
  GitHubBtn.OnClick := @OpenGitHubClick;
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
  LicenseMemo.Lines.Add('AnvilZip {#AppVersion} - Security-first sandboxed archive manager');
  LicenseMemo.Lines.Add('');
  LicenseMemo.Lines.Add(
    'AnvilZip extracts and inspects archives inside an isolated OS sandbox with path-traversal protection, zip-bomb quotas, and Windows Mark-of-the-Web (Zone.Identifier) propagation.'
  );
  LicenseMemo.Lines.Add('');
  LicenseMemo.Lines.Add('License: Dual-licensed under MIT OR Apache-2.0.');
  LicenseMemo.Lines.Add(
    'Full license texts (LICENSE-MIT and LICENSE-APACHE) are installed alongside the application.'
  );
  LicenseMemo.Lines.Add('');
  LicenseMemo.Lines.Add('Source & documentation: https://github.com/ferrumhq/anvilzip');
end;

procedure InitializeWizard;
begin
  InitFormatData;
  InitExtraFormatData;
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
    FinishPathLabel.Caption :=
      'AnvilZip has been successfully installed to:' + #13#10 + ExpandConstant('{app}');
    WizardForm.NextButton.Caption := 'Done';
    WizardForm.BackButton.Visible := False;
    WizardForm.CancelButton.Visible := False;
  end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Params: String;
  ResultCode: Integer;
  ExecOk: Boolean;
begin
  Result := True;
  if CurPageID = IntegrationPage.ID then
  begin
    Params := BuildApplyIntegrationParams;
    ExecOk := ExecAsOriginalUser(
      ExpandConstant('{app}\anvilzip.exe'),
      Params,
      '',
      SW_HIDE,
      ewWaitUntilTerminated,
      ResultCode
    );
    if (not ExecOk) or (ResultCode <> 0) then
    begin
      if MsgBox(
        'AnvilZip could not apply Windows integration (exit code ' + IntToStr(ResultCode) + ').' + #13#10 +
        'Click Yes to retry, or No to continue without applying integration.',
        mbError,
        MB_YESNO
      ) = IDYES then
        Result := False;
    end;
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
      ExecAsOriginalUser(
        ExpandConstant('{app}\anvilzip.exe'),
        '--apply-integration --defaults',
        '',
        SW_HIDE,
        ewWaitUntilTerminated,
        ResultCode
      );
    end;
  end;
end;
