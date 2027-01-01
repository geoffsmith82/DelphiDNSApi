unit ACME.Client.SecureFiles;

// Files that hold a private key: only the current user, administrators and the system may
// read them. Everything else under ProgramData is readable by every user of the machine.

interface

// Writes AContents as UTF-8 without a BOM. The file is restricted before the key goes in. A
// file that is restricted already keeps its permissions, so access that an administrator
// gave to a web server survives a renewal.
procedure WriteSecretFile(const AFileName, AContents: string);

// Restricts a file from an older version. Does nothing when it is restricted already.
procedure RestrictSecretFile(const AFileName: string);

// Creates a folder where others can read but not add or replace files. An existing folder is
// left as it is.
procedure CreateProtectedFolder(const APath: string);

implementation

uses
  {$IFDEF MSWINDOWS}
  Winapi.Windows,
  {$ELSE}
  Posix.SysStat,
  {$ENDIF}
  System.SysUtils, System.Classes, System.IOUtils;

{$IFDEF MSWINDOWS}

const
  SDDL_REVISION_1 = 1;
  PROTECTED_DACL = $80000000;       // PROTECTED_DACL_SECURITY_INFORMATION: nothing inherited

function ConvertSidToStringSidW(Sid: PSID; out StringSid: PWideChar): BOOL; stdcall; external advapi32;
function ConvertStringSecurityDescriptorToSecurityDescriptorW(StringSD: PWideChar; Revision: DWORD;
  out SD: PSecurityDescriptor; Size: PDWORD): BOOL; stdcall; external advapi32;

function CurrentUserSid: string;
var
  Token: THandle;
  Size: DWORD;
  Buffer: TBytes;
  Text: PWideChar;
begin
  if not OpenProcessToken(GetCurrentProcess, TOKEN_QUERY, Token) then
    RaiseLastOSError;
  try
    Size := 0;
    GetTokenInformation(Token, TokenUser, nil, 0, Size);
    SetLength(Buffer, Size);
    if not GetTokenInformation(Token, TokenUser, Pointer(Buffer), Size, Size) then
      RaiseLastOSError;
    if not ConvertSidToStringSidW(PSIDAndAttributes(Buffer)^.Sid, Text) then
      RaiseLastOSError;
    try
      Result := Text;
    finally
      LocalFree(HLOCAL(Text));
    end;
  finally
    CloseHandle(Token);
  end;
end;

// The caller frees it with LocalFree
function Descriptor(const ASddl: string): PSecurityDescriptor;
begin
  if not ConvertStringSecurityDescriptorToSecurityDescriptorW(PWideChar(ASddl), SDDL_REVISION_1, Result, nil) then
    RaiseLastOSError;
end;

function SecretDescriptor: PSecurityDescriptor;
begin
  Result := Descriptor('D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;' + CurrentUserSid + ')');
end;

function IsRestricted(const AFileName: string): Boolean;
var
  Size, Revision: DWORD;
  Buffer: TBytes;
  Control: SECURITY_DESCRIPTOR_CONTROL;
begin
  Size := 0;
  GetFileSecurity(PChar(AFileName), DACL_SECURITY_INFORMATION, nil, 0, Size);
  if Size = 0 then
    RaiseLastOSError;
  SetLength(Buffer, Size);
  if not GetFileSecurity(PChar(AFileName), DACL_SECURITY_INFORMATION, Pointer(Buffer), Size, Size) then
    RaiseLastOSError;
  if not GetSecurityDescriptorControl(Pointer(Buffer), Control, Revision) then
    RaiseLastOSError;
  Result := Control and SE_DACL_PROTECTED <> 0;
end;

procedure RestrictSecretFile(const AFileName: string);
var
  SD: PSecurityDescriptor;
begin
  if IsRestricted(AFileName) then
    Exit;
  SD := SecretDescriptor;
  try
    if not SetFileSecurity(PChar(AFileName), DACL_SECURITY_INFORMATION or PROTECTED_DACL, SD) then
      RaiseLastOSError;
  finally
    LocalFree(HLOCAL(SD));
  end;
end;

procedure CreateRestricted(const AFileName: string);
var
  Attributes: TSecurityAttributes;
  Handle: THandle;
begin
  Attributes.nLength := SizeOf(Attributes);
  Attributes.bInheritHandle := False;
  Attributes.lpSecurityDescriptor := SecretDescriptor;
  try
    Handle := CreateFile(PChar(AFileName), GENERIC_WRITE, 0, @Attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, 0);
    if Handle = INVALID_HANDLE_VALUE then
      RaiseLastOSError;
    CloseHandle(Handle);
  finally
    LocalFree(HLOCAL(Attributes.lpSecurityDescriptor));
  end;
end;

procedure CreateProtectedFolder(const APath: string);
var
  Attributes: TSecurityAttributes;
begin
  if TDirectory.Exists(APath) then
    Exit;
  ForceDirectories(ExtractFileDir(ExcludeTrailingPathDelimiter(APath)));
  Attributes.nLength := SizeOf(Attributes);
  Attributes.bInheritHandle := False;
  Attributes.lpSecurityDescriptor := Descriptor('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;' + CurrentUserSid +
    ')(A;OICI;FRFX;;;BU)');
  try
    if not CreateDirectory(PChar(APath), @Attributes) then
      RaiseLastOSError;
  finally
    LocalFree(HLOCAL(Attributes.lpSecurityDescriptor));
  end;
end;

{$ELSE}

procedure RestrictSecretFile(const AFileName: string);
begin
  if chmod(PAnsiChar(UTF8String(AFileName)), S_IRUSR or S_IWUSR) <> 0 then
    RaiseLastOSError;
end;

procedure CreateRestricted(const AFileName: string);
begin
  TFileStream.Create(AFileName, fmCreate, S_IRUSR or S_IWUSR).Free;
end;

procedure CreateProtectedFolder(const APath: string);
begin
  ForceDirectories(APath);
end;

{$ENDIF}

procedure WriteSecretFile(const AFileName, AContents: string);
var
  Stream: TFileStream;
  Bytes: TBytes;
begin
  if TFile.Exists(AFileName) then
    RestrictSecretFile(AFileName)
  else
    CreateRestricted(AFileName);

  Bytes := TEncoding.UTF8.GetBytes(AContents);
  Stream := TFileStream.Create(AFileName, fmOpenWrite or fmShareExclusive);
  try
    Stream.Size := 0;
    Stream.WriteBuffer(Bytes, Length(Bytes));
  finally
    Stream.Free;
  end;
end;

end.
