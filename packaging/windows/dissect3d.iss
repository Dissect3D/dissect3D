; Dissect3D per-user Windows installer (Inno Setup 6+)
; Build example:
;   iscc /DAppVersion=0.1.0 /DStageDir=dist\windows-x86_64 packaging\windows\dissect3d.iss
; Optional Authenticode signing (required for stable public releases):
;   iscc /DAppVersion=0.1.0 /DStageDir=dist\windows-x86_64 /DSignToolName=signtool packaging\windows\dissect3d.iss

#ifndef AppVersion
  #define AppVersion "0.1.0-dev"
#endif

#ifndef StageDir
  #define StageDir "..\..\dist\windows-x86_64"
#endif

#ifndef WindowsAllowedBuilds
  #define WindowsAllowedBuilds ""
#endif

#ifndef CompatiblePreviewVersions
  #define CompatiblePreviewVersions ""
#endif

[Setup]
#ifdef TestInstall
AppId=Dissect3DInstallerTest
CreateUninstallRegKey=no
#else
AppId=Dissect3D
#endif
AppName=Dissect3D
AppVersion={#AppVersion}
AppPublisher=Dissect3D
AppPublisherURL=https://dissect3d.com
AppSupportURL=https://github.com/Dissect3D/dissect3D/issues
DefaultDirName={localappdata}\Dissect3D
DisableDirPage=yes
DisableProgramGroupPage=yes
UsePreviousAppDir=no
PrivilegesRequired=lowest
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
CloseApplications=no
RestartApplications=no
OutputBaseFilename=Dissect3DSetup-{#AppVersion}-x86_64
Compression=lzma2
SolidCompression=yes
ChangesEnvironment=yes
UninstallDisplayName=Dissect3D
UninstallFilesDir={app}\uninstall
#ifdef SignToolName
SignTool={#SignToolName}
SignedUninstaller=yes
#endif

[Messages]
ConfirmUninstall=Remove %1 binaries and preserve managed data? To reclaim or fully remove managed data, use the explicit removal options in install.ps1.

[Tasks]
#ifndef TestInstall
Name: "addtopath"; Description: "Add Dissect3D to your user PATH"; Flags: checkedonce
#endif

[Files]
Source: "{#StageDir}\bin\dissect3d.exe"; DestDir: "{tmp}\candidate"; Flags: dontcopy noencryption
Source: "{#StageDir}\bin\dissect3d-engine.exe"; DestDir: "{tmp}\candidate"; Flags: dontcopy noencryption
Source: "{#StageDir}\bin\dissect3d-maintenance.exe"; DestDir: "{tmp}\candidate"; Flags: dontcopy noencryption
Source: "{#StageDir}\bin\notices\*"; DestDir: "{tmp}\candidate\notices"; Flags: dontcopy noencryption recursesubdirs
Source: "{#StageDir}\bin\catalog-pin.json"; DestDir: "{tmp}\candidate"; Flags: dontcopy noencryption
Source: "{#StageDir}\bin\catalog\*"; DestDir: "{tmp}\candidate\catalog"; Flags: dontcopy noencryption recursesubdirs
Source: "{#StageDir}\bin\dissect3d.exe"; DestDir: "{app}\bin"; Flags: ignoreversion uninsneveruninstall
Source: "{#StageDir}\bin\dissect3d-engine.exe"; DestDir: "{app}\bin"; Flags: ignoreversion uninsneveruninstall
Source: "{#StageDir}\bin\dissect3d-maintenance.exe"; DestDir: "{app}\bin"; Flags: ignoreversion uninsneveruninstall
Source: "{#StageDir}\bin\notices\*"; DestDir: "{app}\bin\notices"; Flags: ignoreversion recursesubdirs uninsneveruninstall
Source: "{#StageDir}\bin\catalog-pin.json"; DestDir: "{app}\bin"; Flags: ignoreversion uninsneveruninstall
Source: "{#StageDir}\bin\catalog\*"; DestDir: "{app}\bin\catalog"; Flags: ignoreversion recursesubdirs uninsneveruninstall

[Code]
const
  GENERIC_READ = $80000000;
  GENERIC_WRITE = $40000000;
  FILE_SHARE_READ = $00000001;
  FILE_SHARE_WRITE = $00000002;
  OPEN_ALWAYS = 4;
  FILE_FLAG_OPEN_REPARSE_POINT = $00200000;
  FILE_FLAG_BACKUP_SEMANTICS = $02000000;
  READ_CONTROL = $00020000;
  TOKEN_QUERY = 8;
  TOKEN_USER_CLASS = 1;
  SECURITY_DESCRIPTOR_REVISION = 1;
  INVALID_FILE_ATTRIBUTES = $FFFFFFFF;
  INVALID_HANDLE_VALUE = -1;
  OPEN_EXISTING = 3;
  MOVEFILE_REPLACE_EXISTING = 1;
  MOVEFILE_WRITE_THROUGH = 8;
  ERROR_FILE_NOT_FOUND = 2;
  ERROR_PATH_NOT_FOUND = 3;
  LOCKFILE_FAIL_IMMEDIATELY = $00000001;
  LOCKFILE_EXCLUSIVE_LOCK = $00000002;

type
  TOverlapped = record
    Internal: DWORD;
    InternalHigh: DWORD;
    Offset: DWORD;
    OffsetHigh: DWORD;
    hEvent: THandle;
  end;
  TFileInformation = record
    Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh,
      WriteLow, WriteHigh, Volume, SizeHigh, SizeLow, Links, IndexHigh,
      IndexLow: DWORD;
  end;
  TSystemTime = record
    Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds: Word;
  end;
  TSecurityAttributes = record
    Length, Descriptor, InheritHandle: DWORD;
  end;
  TTokenUser = record
    Sid, Attributes: DWORD;
    SidBuffer: array[0..67] of Byte;
  end;

function CreateFileW(
  lpFileName: string;
  dwDesiredAccess, dwShareMode: DWORD;
  lpSecurityAttributes: DWORD;
  dwCreationDisposition, dwFlagsAndAttributes: DWORD;
  hTemplateFile: THandle): THandle;
  external 'CreateFileW@kernel32.dll stdcall';

function CreateFileWithSecurity(
  lpFileName: string;
  dwDesiredAccess, dwShareMode: DWORD;
  var SecurityAttributes: TSecurityAttributes;
  dwCreationDisposition, dwFlagsAndAttributes: DWORD;
  hTemplateFile: THandle): THandle;
  external 'CreateFileW@kernel32.dll stdcall';

function LockFileEx(
  hFile: THandle;
  dwFlags, dwReserved, nNumberOfBytesToLockLow, nNumberOfBytesToLockHigh: DWORD;
  var lpOverlapped: TOverlapped): Integer;
  external 'LockFileEx@kernel32.dll stdcall';

function CloseHandle(hObject: THandle): Integer;
  external 'CloseHandle@kernel32.dll stdcall';

function GetFileAttributesW(lpFileName: string): DWORD;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function GetFileInformationByHandle(Handle: THandle; var Info: TFileInformation): Integer;
  external 'GetFileInformationByHandle@kernel32.dll stdcall';

function MoveFileExW(Source, Destination: string; Flags: DWORD): Integer;
  external 'MoveFileExW@kernel32.dll stdcall';

function FlushFileBuffers(Handle: THandle): Integer;
  external 'FlushFileBuffers@kernel32.dll stdcall';

procedure GetSystemTime(var Utc: TSystemTime);
  external 'GetSystemTime@kernel32.dll stdcall';

#ifdef TestInstall
procedure ExitProcess(Code: Integer);
  external 'ExitProcess@kernel32.dll stdcall';
#endif

function GetCurrentProcess: THandle;
  external 'GetCurrentProcess@kernel32.dll stdcall';

function OpenProcessToken(Process: THandle; Access: DWORD; var Token: THandle): Integer;
  external 'OpenProcessToken@advapi32.dll stdcall';

function GetTokenInformation(Token: THandle; InfoClass: Integer; var Info: TTokenUser;
  InfoLength: DWORD; var UsedLength: DWORD): Integer;
  external 'GetTokenInformation@advapi32.dll stdcall';

function GetFileSecurityInfo(Handle: THandle; ObjectType, SecurityInfo: DWORD;
  var OwnerSid: DWORD; GroupSid, Dacl, Sacl: DWORD; var Descriptor: DWORD): DWORD;
  external 'GetSecurityInfo@advapi32.dll stdcall';

function EqualSid(FirstSid, SecondSid: DWORD): Integer;
  external 'EqualSid@advapi32.dll stdcall';

function ConvertStringSecurityDescriptorToSecurityDescriptorW(Sddl: string; Revision: DWORD;
  var Descriptor: DWORD; DescriptorLength: DWORD): Integer;
  external 'ConvertStringSecurityDescriptorToSecurityDescriptorW@advapi32.dll stdcall';

function LocalFree(Ptr: DWORD): DWORD;
  external 'LocalFree@kernel32.dll stdcall';

var
  MaintenanceLockHandle: THandle;
  CandidateInventory: TStringList;
  UninstallIntent: string;
  UninstallCompleteIntent: string;
  UninstallInventoryDigest: string;
  DataRemovalScope: string;
  DataRemovalRoot: string;
  SetupVerified: Boolean;

function CheckedAttributes(Path: string): DWORD;
var
  ErrorCode: Integer;
begin
  Result := GetFileAttributesW(Path);
  if Result = INVALID_FILE_ATTRIBUTES then
  begin
    ErrorCode := DLLGetLastError;
    if (ErrorCode <> ERROR_FILE_NOT_FOUND) and (ErrorCode <> ERROR_PATH_NOT_FOUND) then
      RaiseException('Cannot inspect installation path: ' + Path);
  end;
end;

function EntryExists(Path: string): Boolean;
begin
  Result := CheckedAttributes(Path) <> INVALID_FILE_ATTRIBUTES;
end;

procedure CheckPhysicalDirectories(Path: string);
var
  Attributes: DWORD;
  Parent: string;
begin
  Parent := ExtractFileDir(Path);
  if (Parent <> '') and (Parent <> Path) then
    CheckPhysicalDirectories(Parent);
  Attributes := CheckedAttributes(Path);
  if (Attributes <> INVALID_FILE_ATTRIBUTES) and
    (((Attributes and FILE_ATTRIBUTE_REPARSE_POINT) <> 0) or
     ((Attributes and FILE_ATTRIBUTE_DIRECTORY) = 0)) then
    RaiseException('Unsafe installation directory: ' + Path);
end;

function IsOrdinaryFile(Handle: THandle): Boolean;
var
  Info: TFileInformation;
begin
  Result := (GetFileInformationByHandle(Handle, Info) <> 0) and (Info.Links = 1) and
    ((Info.Attributes and (FILE_ATTRIBUTE_DIRECTORY or FILE_ATTRIBUTE_REPARSE_POINT)) = 0);
end;

function IsCurrentUserOwned(Handle: THandle): Boolean;
var
  Token: THandle;
  UserInfo: TTokenUser;
  Used, Owner, Descriptor: DWORD;
begin
  Result := False;
  if OpenProcessToken(GetCurrentProcess, TOKEN_QUERY, Token) = 0 then
    Exit;
  try
    if GetTokenInformation(Token, TOKEN_USER_CLASS, UserInfo, 76, Used) = 0 then
      Exit;
    if GetFileSecurityInfo(Handle, 1, 1, Owner, 0, 0, 0, Descriptor) <> 0 then
      Exit;
    try
      Result := (Owner <> 0) and (EqualSid(Owner, UserInfo.Sid) <> 0);
    finally
      LocalFree(Descriptor);
    end;
  finally
    CloseHandle(Token);
  end;
end;

procedure CheckOwnedDirectory(Path: string);
var
  Handle: THandle;
begin
  if not EntryExists(Path) then
    Exit;
  Handle := CreateFileW(Path, READ_CONTROL, FILE_SHARE_READ or FILE_SHARE_WRITE,
    0, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT or FILE_FLAG_BACKUP_SEMANTICS, 0);
  if Handle = INVALID_HANDLE_VALUE then
    RaiseException('Cannot establish directory ownership: ' + Path);
  try
    if not IsCurrentUserOwned(Handle) then
      RaiseException('The installation directory belongs to another user: ' + Path);
  finally
    CloseHandle(Handle);
  end;
end;

procedure CheckOrdinaryFile(Path: string);
var
  Handle: THandle;
begin
  Handle := CreateFileW(Path, GENERIC_READ, FILE_SHARE_READ or FILE_SHARE_WRITE,
    0, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, 0);
  if Handle = INVALID_HANDLE_VALUE then
    RaiseException('Cannot prove ownership of installation file: ' + Path);
  try
    if not IsOrdinaryFile(Handle) or not IsCurrentUserOwned(Handle) then
      RaiseException('Unsafe installation file: ' + Path);
  finally
    CloseHandle(Handle);
  end;
end;

function AcquireExclusiveDeploymentLock(InstallRoot: string): Boolean;
var
  LockPath: string;
  Overlapped: TOverlapped;
  Security: TSecurityAttributes;
begin
  Result := False;
  if (MaintenanceLockHandle <> 0) and (MaintenanceLockHandle <> INVALID_HANDLE_VALUE) then
  begin
    Result := True;
    Exit;
  end;
  CheckPhysicalDirectories(InstallRoot);
  if not ForceDirectories(InstallRoot) then
    Exit;
  CheckOwnedDirectory(InstallRoot);
  LockPath := AddBackslash(InstallRoot) + '.maintenance.lock';
  if ConvertStringSecurityDescriptorToSecurityDescriptorW(
    'D:P(A;;GA;;;OW)', SECURITY_DESCRIPTOR_REVISION, Security.Descriptor, 0) = 0 then
    Exit;
  try
    Security.Length := 12;
    Security.InheritHandle := 0;
    MaintenanceLockHandle := CreateFileWithSecurity(
      LockPath, GENERIC_READ or GENERIC_WRITE, FILE_SHARE_READ or FILE_SHARE_WRITE,
      Security, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL or FILE_FLAG_OPEN_REPARSE_POINT, 0);
  finally
    LocalFree(Security.Descriptor);
  end;
  if MaintenanceLockHandle = INVALID_HANDLE_VALUE then
    Exit;
  if not IsOrdinaryFile(MaintenanceLockHandle) or not IsCurrentUserOwned(MaintenanceLockHandle) then
  begin
    CloseHandle(MaintenanceLockHandle);
    MaintenanceLockHandle := INVALID_HANDLE_VALUE;
    Exit;
  end;
  Overlapped.Internal := 0;
  Overlapped.InternalHigh := 0;
  Overlapped.Offset := 0;
  Overlapped.OffsetHigh := 0;
  Overlapped.hEvent := 0;
  if LockFileEx(
    MaintenanceLockHandle,
    LOCKFILE_EXCLUSIVE_LOCK or LOCKFILE_FAIL_IMMEDIATELY,
    0,
    1,
    0,
    Overlapped) = 0 then
  begin
    CloseHandle(MaintenanceLockHandle);
    MaintenanceLockHandle := INVALID_HANDLE_VALUE;
    Exit;
  end;
  Result := True;
end;

procedure ReleaseDeploymentLock;
begin
  if (MaintenanceLockHandle <> 0) and (MaintenanceLockHandle <> INVALID_HANDLE_VALUE) then
  begin
    CloseHandle(MaintenanceLockHandle);
    MaintenanceLockHandle := INVALID_HANDLE_VALUE;
  end;
end;

function OwnedPath(Name: string): string;
begin
  Result := AddBackslash(ExpandConstant('{app}')) + Name;
end;

procedure CheckInstallRoot;
begin
#ifndef TestInstall
  if CompareText(RemoveBackslashUnlessRoot(ExpandConstant('{app}')),
      ExpandConstant('{localappdata}\Dissect3D')) <> 0 then
    RaiseException('Dissect3D requires its canonical per-user installation directory.');
#endif
  CheckPhysicalDirectories(ExpandConstant('{app}'));
  CheckPhysicalDirectories(OwnedPath('uninstall'));
  CheckOwnedDirectory(ExpandConstant('{app}'));
  CheckOwnedDirectory(OwnedPath('uninstall'));
end;

function InitializeSetup: Boolean;
var
  Host: TWindowsVersion;
begin
  GetWindowsVersionEx(Host);
  Result := Host.NTPlatform and (Host.ProductType = VER_NT_WORKSTATION) and
    (Host.Major = 10) and (Host.Minor = 0) and (Host.Build >= 19045);
#ifndef TestInstall
  Result := Result and (Pos(',' + IntToStr(Host.Build) + ',', ',{#WindowsAllowedBuilds},') <> 0);
#endif
  if not Result then
    SuppressibleMsgBox('This Windows version is not covered by this Dissect3D installer.', mbError, MB_OK, IDOK);
end;

function ReadMetadata(Path: string): string;
var
  Bytes: AnsiString;
begin
  Result := '';
  if not EntryExists(Path) then
    Exit;
  CheckOrdinaryFile(Path);
  if not LoadStringFromFile(Path, Bytes) then
    RaiseException('Cannot read installer metadata: ' + Path);
  Result := Utf8Decode(Bytes);
end;

procedure WriteMetadata(Path, Text: string);
var
  TempPath: string;
  Handle: THandle;
begin
  TempPath := Path + '.new';
  if EntryExists(TempPath) then
  begin
    CheckOrdinaryFile(TempPath);
    if (ReadMetadata(TempPath) <> Text) and not EntryExists(OwnedPath('.maintenance.pending')) then
      RaiseException('Unrecognized installer metadata: ' + TempPath);
  end;
  if EntryExists(Path) then
    CheckOrdinaryFile(Path);
  if not SaveStringToFile(TempPath, Utf8Encode(Text), False) then
    RaiseException('Cannot stage installer metadata: ' + Path);
  Handle := CreateFileW(TempPath, GENERIC_WRITE, FILE_SHARE_READ, 0,
    OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, 0);
  if Handle = INVALID_HANDLE_VALUE then
    RaiseException('Cannot open staged installer metadata: ' + Path);
  try
    if not IsOrdinaryFile(Handle) or (FlushFileBuffers(Handle) = 0) then
      RaiseException('Cannot settle installer metadata: ' + Path);
  finally
    CloseHandle(Handle);
  end;
  if MoveFileExW(TempPath, Path, MOVEFILE_REPLACE_EXISTING or MOVEFILE_WRITE_THROUGH) = 0 then
    RaiseException('Cannot activate installer metadata: ' + Path);
end;

procedure RemoveMetadata(Name: string);
var
  Path: string;
begin
  Path := OwnedPath(Name);
  if not EntryExists(Path) then
    Exit;
  CheckOrdinaryFile(Path);
  if not DeleteFile(Path) then
    RaiseException('Cannot remove installer metadata: ' + Path);
end;

procedure BindMaintenance(Expected: string);
var
  Path: string;
begin
  Path := OwnedPath('.maintenance.pending');
  if EntryExists(Path) then
  begin
    if ReadMetadata(Path) <> Expected then
      RaiseException('Another maintenance operation is pending. Retry the original operation.');
  end
  else
    WriteMetadata(Path, Expected);
end;

procedure CollectInventory(Root, Relative: string; Inventory: TStringList);
var
  Search: TFindRec;
  Folder, Path, Item: string;
begin
  Folder := AddBackslash(Root) + Relative;
  if not EntryExists(Folder) then
    Exit;
  CheckPhysicalDirectories(Folder);
  CheckOwnedDirectory(Folder);
  if not FindFirst(AddBackslash(Folder) + '*', Search) then
    Exit;
  try
    repeat
      if (Search.Name <> '.') and (Search.Name <> '..') then
      begin
        Item := Relative + Search.Name;
        Path := AddBackslash(Root) + Item;
        if (Search.Attributes and FILE_ATTRIBUTE_REPARSE_POINT) <> 0 then
          RaiseException('Linked deployment entries are unsupported: ' + Path);
        if (Search.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0 then
          CollectInventory(Root, AddBackslash(Item), Inventory)
        else
        begin
          CheckOrdinaryFile(Path);
          Inventory.Add(GetSHA256OfFile(Path) + '|' + Item);
        end;
      end;
    until not FindNext(Search);
  finally
    FindClose(Search);
  end;
end;

function InventoryHasPath(Inventory: TStringList; Path: string): Boolean;
begin
  Result := Pos('|' + Path + #13#10, Inventory.Text) <> 0;
end;

function IsOwnedRemovalFile(Inventory: TStringList; Item: string): Boolean;
begin
  Result := Inventory.IndexOf(Item) >= 0;
  if not Result and (DataRemovalScope = 'full') and
     (CompareText(Copy(Item, 66, Length(Item)), 'dissect3d-engine.exe') = 0) then
    Result := InventoryHasPath(Inventory, 'dissect3d-engine.exe');
end;

procedure CheckLiveInventory(OldInventory, RetryInventory: TStringList; RemoveObsolete, Repair: Boolean);
var
  Live: TStringList;
  Index: Integer;
  Item, Path: string;
begin
  Live := TStringList.Create;
  try
    CollectInventory(OwnedPath('bin'), '', Live);
    for Index := 0 to Live.Count - 1 do
    begin
      Item := Live[Index];
      Path := Copy(Item, 66, Length(Item));
      if not IsOwnedRemovalFile(OldInventory, Item) and (RetryInventory.IndexOf(Item) < 0) and
         not (Repair and InventoryHasPath(OldInventory, Path)) then
        RaiseException('Unrecognized deployment file: ' + Path);
      if RemoveObsolete and not InventoryHasPath(CandidateInventory, Path) then
        if not DeleteFile(OwnedPath('bin\' + Path)) then
          RaiseException('Cannot remove obsolete deployment file: ' + Path);
    end;
  finally
    Live.Free;
  end;
end;

function ReceiptVersion: string;
var
  Receipt: string;
  FirstQuote, LastQuote: Integer;
begin
  Receipt := ReadMetadata(OwnedPath('install.json'));
  Result := '';
  if Receipt = '' then
    Exit;
  if Pos('"schema_version": "1.0"', Receipt) = 0 then
    RaiseException('Unrecognized Dissect3D install receipt.');
  FirstQuote := Pos('"version": "', Receipt);
  if FirstQuote = 0 then
    RaiseException('Missing version in Dissect3D install receipt.');
  Receipt := Copy(Receipt, FirstQuote + 12, Length(Receipt));
  LastQuote := Pos('"', Receipt);
  if LastQuote < 2 then
    RaiseException('Invalid version in Dissect3D install receipt.');
  Result := Copy(Receipt, 1, LastQuote - 1);
end;

function IsCompatiblePreview(Preview, Stable: string): Boolean;
var
  Prefix, Revision: string;
  Index: Integer;
begin
  Result := False;
  if Pos('-', Stable) <> 0 then
    Exit;
  Prefix := Stable + '-rc.';
  if Pos(Prefix, Preview) <> 1 then
    Exit;
  Revision := Copy(Preview, Length(Prefix) + 1, Length(Preview));
  if (Revision = '') or (Revision[1] = '0') then
    Exit;
  for Index := 1 to Length(Revision) do
    if (Revision[Index] < '0') or (Revision[Index] > '9') then
      Exit;
  Result := Pos(',' + Preview + ',', ',{#CompatiblePreviewVersions},') <> 0;
end;

procedure CheckVersionTransition(Previous, Candidate, Pending: string);
var
  OldVersion, NewVersion: Int64;
  ExplicitPreview: string;
begin
  ExplicitPreview := ExpandConstant('{param:UPGRADEFROM|}');
  if ExplicitPreview <> '' then
  begin
    if IsCompatiblePreview(ExplicitPreview, Candidate) and
       ((ExplicitPreview = Previous) or
        ((Previous = Candidate) and (ReadMetadata(OwnedPath('.maintenance.pending')) = Pending))) then
      Exit;
    RaiseException('This deployment does not match an approved preview-to-stable upgrade.');
  end;
  if (Previous = '') or (Previous = Candidate) then
    Exit;
  if (Pos('-', Previous) <> 0) or (Pos('-', Candidate) <> 0) or
     not StrToVersion(Previous, OldVersion) or not StrToVersion(Candidate, NewVersion) or
     (ComparePackedVersion(OldVersion, NewVersion) >= 0) then
    RaiseException('This deployment cannot be upgraded to the selected version.');
end;

function ResolveInstallSource: string;
begin
  Result := ExpandConstant('{param:INSTALLSOURCE|inno_setup}');
  if (Result <> 'inno_setup') and (Result <> 'install_script') then
    RaiseException('Unknown Dissect3D installer source.');
end;

function VerifyExecutableVersion(Bin, Name, Version: string): Boolean;
var
  Code: Integer;
  Output: TExecOutput;
begin
  Result := False;
  if not ExecAndCaptureOutput(AddBackslash(Bin) + Name + '.exe', '--version',
      Bin, SW_HIDE, ewWaitUntilTerminated, Code, Output) or (Code <> 0) or Output.Error then
    Exit;
  if GetArrayLength(Output.StdOut) <> 1 then
    Exit;
  Result := Trim(Output.StdOut[0]) = Name + ' ' + Version;
end;

function VerifyPackagedDeployment(Bin, Version: string): Boolean;
var
  Code: Integer;
begin
  Result := Exec(AddBackslash(Bin) + 'dissect3d-engine.exe', '--verify-packaged-deployment',
    Bin, SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0) and
    VerifyExecutableVersion(Bin, 'dissect3d-engine', Version) and
    VerifyExecutableVersion(Bin, 'dissect3d', Version) and
    VerifyExecutableVersion(Bin, 'dissect3d-maintenance', Version);
end;

procedure InstallPathEntry;
#ifndef TestInstall
var
  OriginalPath, Bin: string;
#endif
begin
#ifndef TestInstall
  if not WizardIsTaskSelected('addtopath') then
    Exit;
  Bin := OwnedPath('bin');
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OriginalPath) then
    OriginalPath := '';
  if Pos(';' + Uppercase(Bin) + ';', ';' + Uppercase(OriginalPath) + ';') <> 0 then
    Exit;
  WriteMetadata(OwnedPath('.path-entry'), Bin);
  if OriginalPath <> '' then
    OriginalPath := OriginalPath + ';';
  if not RegWriteExpandStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OriginalPath + Bin) then
    RaiseException('Cannot add Dissect3D to the user PATH.');
#endif
end;

procedure RemovePathEntry;
var
  OriginalPath, Bin, Padded: string;
  Index: Integer;
begin
  Bin := OwnedPath('bin');
  if ReadMetadata(OwnedPath('.path-entry')) <> Bin then
    Exit;
  if RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OriginalPath) then
  begin
    Padded := ';' + OriginalPath + ';';
    Index := Pos(';' + Bin + ';', Padded);
    if Index > 0 then
    begin
      Delete(Padded, Index, Length(Bin) + 1);
      if Padded = ';' then
        OriginalPath := ''
      else
        OriginalPath := Copy(Padded, 2, Length(Padded) - 2);
      if not RegWriteExpandStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OriginalPath) then
        RaiseException('Cannot remove Dissect3D from the user PATH.');
    end;
  end;
  RemoveMetadata('.path-entry');
end;

function PrepareToInstall(var NeedsRestart: Boolean): string;
var
  Stage, Pending, Previous: string;
  OldInventory, RetryInventory: TStringList;
  Repair: Boolean;
begin
  Result := '';
  try
    CheckInstallRoot;
    ResolveInstallSource;
    if not AcquireExclusiveDeploymentLock(ExpandConstant('{app}')) then
      RaiseException('Dissect3D is busy. Finish active jobs, run "dissect3d engine stop", and retry.');
    CheckInstallRoot;

    Stage := ExpandConstant('{tmp}\candidate');
    ExtractTemporaryFiles('{tmp}\candidate\*');
    if not VerifyPackagedDeployment(Stage, '{#AppVersion}') then
      RaiseException('The staged Dissect3D deployment failed verification.');
    if CandidateInventory = nil then
      CandidateInventory := TStringList.Create;
    CandidateInventory.Clear;
    CandidateInventory.Sorted := True;
    CollectInventory(Stage, '', CandidateInventory);
    Pending := 'install|{#AppVersion}|' + GetSHA256OfUnicodeString(CandidateInventory.Text);
    Previous := ReceiptVersion;
    CheckVersionTransition(Previous, '{#AppVersion}', Pending);

    OldInventory := TStringList.Create;
    RetryInventory := TStringList.Create;
    try
      if Previous <> '' then
      begin
        OldInventory.Text := ReadMetadata(OwnedPath('.payload.inventory'));
        if OldInventory.Count = 0 then
          RaiseException('The existing installation has no recognized payload inventory.');
      end;
      if ReadMetadata(OwnedPath('.maintenance.pending')) = Pending then
        RetryInventory.Text := CandidateInventory.Text;
      Repair := (Previous = '{#AppVersion}') and (OldInventory.Text = CandidateInventory.Text);
      CheckLiveInventory(OldInventory, RetryInventory, False, Repair);
      BindMaintenance(Pending);
      CheckLiveInventory(OldInventory, RetryInventory, True, Repair);
    finally
      RetryInventory.Free;
      OldInventory.Free;
    end;
  except
    Result := GetExceptionMessage;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Live: TStringList;
  Receipt: string;
  Utc: TSystemTime;
begin
  if CurStep <> ssPostInstall then
    Exit;
#ifdef TestInstall
  if ExpandConstant('{param:QAINTERRUPT|}') = 'payload' then
    RaiseException('Test interruption after payload replacement.');
#endif
  Live := TStringList.Create;
  try
    Live.Sorted := True;
    CollectInventory(OwnedPath('bin'), '', Live);
    if (Live.Text <> CandidateInventory.Text) or
       not VerifyPackagedDeployment(OwnedPath('bin'), '{#AppVersion}') then
      RaiseException('Installed deployment failed verification. Rerun the same verified installer.');
  finally
    Live.Free;
  end;
  GetSystemTime(Utc);
  Receipt :=
    '{' + #10 +
    '  "schema_version": "1.0",' + #10 +
    '  "version": "{#AppVersion}",' + #10 +
    '  "install_source": "' + ResolveInstallSource + '",' + #10 +
    '  "installed_at": "' + Format('%.4d-%.2d-%.2dT%.2d:%.2d:%.2dZ', [Utc.Year, Utc.Month, Utc.Day, Utc.Hour, Utc.Minute, Utc.Second]) + '"' + #10 +
    '}' + #10;
  WriteMetadata(OwnedPath('.payload.inventory'), CandidateInventory.Text);
  WriteMetadata(OwnedPath('install.json'), Receipt);
  if ReadMetadata(OwnedPath('install.json')) <> Receipt then
    RaiseException('The installed receipt failed verification.');
#ifdef TestInstall
  if ExpandConstant('{param:QAINTERRUPT|}') = 'receipt' then
    RaiseException('Test interruption after receipt persistence.');
#endif
  InstallPathEntry;
  RemoveMetadata('.maintenance.pending');
  SetupVerified := True;
end;

function GetCustomSetupExitCode: Integer;
begin
  Result := 1;
  if SetupVerified then
    Result := 0;
end;

procedure DeinitializeSetup;
begin
  if CandidateInventory <> nil then
    CandidateInventory.Free;
  ReleaseDeploymentLock;
end;

function HasRemovalFlag(Flag: string): Boolean;
var
  Index: Integer;
begin
  Result := True;
  for Index := 1 to ParamCount do
    if CompareText(ParamStr(Index), Flag) = 0 then
      Exit;
  Result := False;
end;

procedure SelectDataRemoval;
var
  Reclaim, Purge: Boolean;
begin
  if ExpandConstant('{param:PURGEDATA|0}') <> '0' then
    RaiseException('Use confirmed full removal to remove managed data.');
  Reclaim := HasRemovalFlag('/RECLAIM');
  Purge := HasRemovalFlag('/PURGE');
  if Reclaim and Purge then
    RaiseException('Select one removal scope.');
  DataRemovalRoot := ExpandConstant('{param:DATAROOT|}');
  if Reclaim then
  begin
    if not HasRemovalFlag('/CONFIRMRECLAIM') or HasRemovalFlag('/CONFIRMFULL') then
      RaiseException('Export important results before removal. Reclamation keeps results and required metadata. Enroll again after reinstalling. Confirm with /CONFIRMRECLAIM.');
    DataRemovalScope := 'default';
  end
  else if Purge then
  begin
    if not HasRemovalFlag('/CONFIRMFULL') or HasRemovalFlag('/CONFIRMRECLAIM') then
      RaiseException('Export important results before removal. Full removal deletes managed data including results. Confirm with /CONFIRMFULL.');
    DataRemovalScope := 'full';
  end
  else
  begin
    if (DataRemovalRoot <> '') or HasRemovalFlag('/CONFIRMRECLAIM') or HasRemovalFlag('/CONFIRMFULL') then
      RaiseException('Choose a removal scope for the selected data root.');
    Exit;
  end;
  if (Length(DataRemovalRoot) < 4) or (Copy(DataRemovalRoot, 2, 2) <> ':\') or
     (ExpandFileName(DataRemovalRoot) <> DataRemovalRoot) or (Pos('"', DataRemovalRoot) <> 0) or
     (RemoveBackslashUnlessRoot(DataRemovalRoot) <> DataRemovalRoot) then
    RaiseException('Select an absolute physical data directory with /DATAROOT.');
end;

procedure CheckPathEntryRecord;
begin
  if EntryExists(OwnedPath('.path-entry')) and (ReadMetadata(OwnedPath('.path-entry')) <> OwnedPath('bin')) then
    RaiseException('Unrecognized installer PATH entry. Verify the installation before removing it.');
end;

function DataRootIdentity: string;
var
  Handle: THandle;
  Info: TFileInformation;
begin
  CheckPhysicalDirectories(DataRemovalRoot);
  Handle := CreateFileW(DataRemovalRoot, READ_CONTROL, FILE_SHARE_READ or FILE_SHARE_WRITE,
    0, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT or FILE_FLAG_BACKUP_SEMANTICS, 0);
  if Handle = INVALID_HANDLE_VALUE then
    RaiseException('Cannot open the selected data directory.');
  try
    if not IsCurrentUserOwned(Handle) or (GetFileInformationByHandle(Handle, Info) = 0) or
       ((Info.Attributes and FILE_ATTRIBUTE_DIRECTORY) = 0) or
       ((Info.Attributes and FILE_ATTRIBUTE_REPARSE_POINT) <> 0) then
      RaiseException('Cannot prove ownership of the selected data directory.');
    Result := Format('%.8x:%.8x:%.8x', [Info.Volume, Info.IndexHigh, Info.IndexLow]);
    Result := Uppercase(Result);
  finally
    CloseHandle(Handle);
  end;
end;

function PayloadInventoryDigest(Inventory: TStringList): string;
begin
  if DataRemovalScope = '' then
    Result := GetSHA256OfUnicodeString(Inventory.Text)
  else
    Result := Lowercase(GetSHA256OfFile(OwnedPath('.payload.inventory')));
end;

function DataRemovalMarker(State, Version, Digest: string): string;
begin
  Result := State + '|' + DataRemovalScope + '|' + Version + '|' + Digest + '|' + DataRootIdentity;
end;

procedure SettleDataRemoval;
var
  Inventory, Live: TStringList;
  Pending, Version, Digest, HelperName, HelperPath, Command: string;
  Handle: THandle;
  Code: Integer;
begin
  if DataRemovalScope = '' then
    Exit;
  Pending := ReadMetadata(OwnedPath('.maintenance.pending'));
  if Pos('uninstall-complete|settled|' + DataRemovalScope + '|', Pending) = 1 then
    Exit;
  if not EntryExists(OwnedPath('.maintenance.pending')) and
     not EntryExists(OwnedPath('install.json')) and
     not EntryExists(OwnedPath('.payload.inventory')) then
    Exit;
  Version := ReceiptVersion;
  Inventory := TStringList.Create;
  Live := TStringList.Create;
  try
    Inventory.Text := ReadMetadata(OwnedPath('.payload.inventory'));
    if (Version = '') or (Inventory.Count = 0) then
      RaiseException('No recognized Dissect3D install receipt and payload inventory.');
    Digest := PayloadInventoryDigest(Inventory);
    if Pending = DataRemovalMarker('settled', Version, Digest) then
      Exit;
    if EntryExists(OwnedPath('.maintenance.pending')) and
       (Pending <> DataRemovalMarker('pending', Version, Digest)) then
      RaiseException('Another maintenance operation is pending. Retry the original operation.');
    if DataRemovalScope = 'default' then
    begin
      Live.Sorted := True;
      CollectInventory(OwnedPath('bin'), '', Live);
      if Live.Text <> Inventory.Text then
        RaiseException('Verified binaries are required for reclamation. Repair the installation and retry.');
      HelperName := 'dissect3d-engine.exe';
    end
    else
    begin
      CheckLiveInventory(Inventory, Live, False, False);
      HelperName := 'dissect3d-maintenance.exe';
    end;
    HelperPath := OwnedPath('bin\' + HelperName);
    Handle := CreateFileW(HelperPath, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING,
      FILE_FLAG_OPEN_REPARSE_POINT, 0);
    if Handle = INVALID_HANDLE_VALUE then
      RaiseException('Cannot open the installed data removal helper.');
    try
      if not IsOrdinaryFile(Handle) or not IsCurrentUserOwned(Handle) or
         (Inventory.IndexOf(GetSHA256OfFile(HelperPath) + '|' + HelperName) < 0) then
        RaiseException('The installed data removal helper failed verification.');
      Command := '--uninstall-data ' + DataRemovalScope + ' "' + DataRemovalRoot + '" --yes';
      if not Exec(HelperPath, Command, OwnedPath('bin'), SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
        RaiseException('Managed data removal did not complete. Finish active work, stop the engine and retry the same confirmed removal.');
    finally
      CloseHandle(Handle);
    end;
  finally
    Live.Free;
    Inventory.Free;
  end;
end;

procedure CheckCompletedRemoval(Pending, Version: string; Inventory, Empty: TStringList);
var
  Recorded, Digest, Prefix, Suffix: string;
  Separator: Integer;
begin
  Prefix := 'uninstall-complete|';
  Recorded := Copy(Pending, Length(Prefix) + 1, Length(Pending));
  if DataRemovalScope <> '' then
  begin
    Prefix := 'settled|' + DataRemovalScope + '|';
    Suffix := '|' + DataRootIdentity;
    if (Pos(Prefix, Recorded) <> 1) or
       (Copy(Recorded, Length(Recorded) - Length(Suffix) + 1, Length(Suffix)) <> Suffix) then
      RaiseException('Retry the original removal scope and data directory.');
    Recorded := Copy(Recorded, Length(Prefix) + 1, Length(Recorded) - Length(Prefix) - Length(Suffix));
  end;
  Separator := Pos('|', Recorded);
  Digest := Copy(Recorded, Separator + 1, Length(Recorded));
  Recorded := Copy(Recorded, 1, Separator - 1);
  if (Recorded = '') or (Length(Digest) <> 64) or
     (EntryExists(OwnedPath('install.json')) and (Version <> Recorded)) or
     (EntryExists(OwnedPath('.payload.inventory')) and (PayloadInventoryDigest(Inventory) <> Digest)) or
     EntryExists(OwnedPath('.path-entry')) then
    RaiseException('The completed removal does not match the remaining installer metadata.');
  CheckLiveInventory(Empty, Empty, False, False);
end;

function InitializeUninstall: Boolean;
var
  Inventory, Empty: TStringList;
  Version, Pending, Digest: string;
  Separator: Integer;
begin
  Result := False;
  try
    SelectDataRemoval;
    CheckInstallRoot;
    CheckPathEntryRecord;
    SettleDataRemoval;
    if not AcquireExclusiveDeploymentLock(ExpandConstant('{app}')) then
      RaiseException('Dissect3D is busy. Finish active jobs, run "dissect3d engine stop", and retry.');
    CheckInstallRoot;
    CheckPathEntryRecord;
    Version := ReceiptVersion;
    Inventory := TStringList.Create;
    Empty := TStringList.Create;
    try
      Pending := ReadMetadata(OwnedPath('.maintenance.pending'));
      Inventory.Text := ReadMetadata(OwnedPath('.payload.inventory'));
      if Pos('uninstall-complete|', Pending) = 1 then
      begin
        CheckCompletedRemoval(Pending, Version, Inventory, Empty);
        UninstallCompleteIntent := Pending;
        Result := True;
        Exit;
      end;
      if not EntryExists(OwnedPath('install.json')) and
         not EntryExists(OwnedPath('.payload.inventory')) and
         not EntryExists(OwnedPath('.maintenance.pending')) and
         not EntryExists(OwnedPath('.path-entry')) then
      begin
        { The payload transaction finished. Inno may still need to remove its registration. }
        CheckLiveInventory(Empty, Empty, False, False);
        Result := True;
        Exit;
      end;
      if (Version = '') and (Pos('uninstall|', Pending) = 1) then
      begin
        Version := Copy(Pending, 11, Length(Pending));
        Separator := Pos('|', Version);
        Version := Copy(Version, 1, Separator - 1);
      end;
      if (Version = '') or (Inventory.Count = 0) then
        RaiseException('No recognized Dissect3D install receipt and payload inventory.');
      CheckLiveInventory(Inventory, Empty, False, False);
      Digest := PayloadInventoryDigest(Inventory);
      if DataRemovalScope = '' then
        Pending := 'uninstall|' + Version + '|' + Digest
      else
      begin
        Pending := DataRemovalMarker('settled', Version, Digest);
        if not EntryExists(OwnedPath('.maintenance.pending')) then
          RaiseException('Managed data removal has not settled. Retry the same confirmed removal.');
      end;
      if EntryExists(OwnedPath('.maintenance.pending')) and (ReadMetadata(OwnedPath('.maintenance.pending')) <> Pending) then
        RaiseException('Another maintenance operation is pending. Retry the original operation.');
      UninstallIntent := Pending;
      UninstallInventoryDigest := Digest;
      Result := True;
    finally
      Empty.Free;
      Inventory.Free;
    end;
  except
    SuppressibleMsgBox(GetExceptionMessage, mbError, MB_OK, IDOK);
  end;
end;

procedure RemoveVerifiedPayload;
var
  Live, Owned: TStringList;
  Index: Integer;
  Path: string;
begin
  Live := TStringList.Create;
  Owned := TStringList.Create;
  try
    Owned.Text := ReadMetadata(OwnedPath('.payload.inventory'));
    if PayloadInventoryDigest(Owned) <> UninstallInventoryDigest then
      RaiseException('The deployment inventory changed while confirming removal.');
    if (DataRemovalScope <> '') and
       (DataRemovalMarker('settled', ReceiptVersion, UninstallInventoryDigest) <> UninstallIntent) then
      RaiseException('The selected data directory changed while confirming removal.');
    CollectInventory(OwnedPath('bin'), '', Live);
    for Index := 0 to Live.Count - 1 do
      if not IsOwnedRemovalFile(Owned, Live[Index]) then
        RaiseException('The deployment changed while confirming removal.');
    BindMaintenance(UninstallIntent);
    for Index := 0 to Live.Count - 1 do
    begin
      Path := OwnedPath('bin\' + Copy(Live[Index], 66, Length(Live[Index])));
      if not DeleteFile(Path) then
        RaiseException('Cannot remove owned deployment file: ' + Path);
    end;
    Live.Clear;
    CollectInventory(OwnedPath('bin'), '', Live);
    if Live.Count <> 0 then
      RaiseException('Removal is incomplete. Close applications using the deployment and retry.');
  finally
    Owned.Free;
    Live.Free;
  end;
  RemovePathEntry;
  if DataRemovalScope = '' then
    UninstallCompleteIntent := 'uninstall-complete|' + Copy(UninstallIntent, 11, Length(UninstallIntent))
  else
    UninstallCompleteIntent := 'uninstall-complete|' + UninstallIntent;
  WriteMetadata(OwnedPath('.maintenance.pending'), UninstallCompleteIntent);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep <> usUninstall then
    Exit;
  if UninstallIntent <> '' then
    RemoveVerifiedPayload;
  if UninstallCompleteIntent = '' then
    Exit;
#ifdef TestInstall
  if ExpandConstant('{param:QAINTERRUPT|}') = 'uninstall-payload' then
    ExitProcess(123);
#endif
  RemoveMetadata('install.json');
#ifdef TestInstall
  if ExpandConstant('{param:QAINTERRUPT|}') = 'uninstall-receipt' then
    ExitProcess(123);
#endif
  RemoveMetadata('.payload.inventory');
#ifdef TestInstall
  if ExpandConstant('{param:QAINTERRUPT|}') = 'uninstall-inventory' then
    ExitProcess(123);
#endif
  RemoveMetadata('.maintenance.pending');
#ifdef TestInstall
  if ExpandConstant('{param:QAINTERRUPT|}') = 'uninstall-pending' then
    ExitProcess(123);
#endif
end;

procedure DeinitializeUninstall;
begin
  ReleaseDeploymentLock;
end;
