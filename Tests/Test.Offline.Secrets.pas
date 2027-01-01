unit Test.Offline.Secrets;

interface

uses
  DUnitX.TestFramework;

type
  [TestFixture]
  TKeyStoreTests = class
  strict private
    FFolder: string;
  public
    [Setup] procedure Setup;
    [TearDown] procedure TearDown;
    [Test] procedure Key_Comes_Back_And_Is_Not_In_The_File;
    [Test] procedure Empty_Key_Is_Removed;
    [Test] procedure Key_For_The_Whole_Machine_Is_Encrypted_Again;
    [Test] procedure Damaged_Store_Is_Not_Overwritten;
    [Test] procedure Secret_File_Is_For_Few;
    [Test] procedure Secret_File_Keeps_What_An_Administrator_Gave;
  end;

implementation

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.IOUtils, System.JSON, System.NetEncoding,
  ApiKeyStore, ApiKeyStore.Windows, ACME.Client.SecureFiles;

type
  TStore = class(TWindowsApiKeyStore)
  protected
    function StoreFileName: string; override;
  public
    FileName: string;
  end;

  TBlob = record
    Size: DWORD;
    Data: PByte;
  end;

function CryptProtectData(const AIn: TBlob; ADescription: PWideChar; AEntropy, AReserved, APrompt: Pointer; AFlags: DWORD;
  out AOut: TBlob): BOOL; stdcall; external 'crypt32.dll';
function ConvertSecurityDescriptorToStringSecurityDescriptorW(ASD: Pointer; ARevision, AWhat: DWORD; out AText: PWideChar;
  ASize: PDWORD): BOOL; stdcall; external advapi32;
function ConvertStringSecurityDescriptorToSecurityDescriptorW(AText: PWideChar; ARevision: DWORD; out ASD: Pointer;
  ASize: PDWORD): BOOL; stdcall; external advapi32;

function TStore.StoreFileName: string;
begin
  Result := FileName;
end;

function Rights(const AFileName: string): string;
var
  Size: DWORD;
  Buffer: TBytes;
  Text: PWideChar;
begin
  Size := 0;
  GetFileSecurity(PChar(AFileName), DACL_SECURITY_INFORMATION, nil, 0, Size);
  SetLength(Buffer, Size);
  Win32Check(GetFileSecurity(PChar(AFileName), DACL_SECURITY_INFORMATION, Pointer(Buffer), Size, Size));
  Win32Check(ConvertSecurityDescriptorToStringSecurityDescriptorW(Pointer(Buffer), 1, DACL_SECURITY_INFORMATION, Text, nil));
  Result := Text;
  LocalFree(HLOCAL(Text));
end;

procedure TKeyStoreTests.Setup;
begin
  FFolder := TPath.Combine(TPath.GetTempPath, TPath.GetGUIDFileName);
  TDirectory.CreateDirectory(FFolder);
end;

procedure TKeyStoreTests.TearDown;
begin
  TDirectory.Delete(FFolder, True);
end;

procedure TKeyStoreTests.Key_Comes_Back_And_Is_Not_In_The_File;
var
  Store: TStore;
begin
  Store := TStore.Create;
  try
    Store.FileName := TPath.Combine(FFolder, 'k.json');
    Assert.AreEqual('', Store.LoadApiKey('a'));
    Store.SaveSetting('s', 'plain');               // without a file before
    Store.SaveApiKey('a', 'first');
    Store.SaveApiKey('a', 'sec'#$00E9'ret');
    Assert.AreEqual('sec'#$00E9'ret', Store.LoadApiKey('a'));
    Assert.AreEqual('plain', Store.LoadSetting('s'));
    Assert.DoesNotContain(TFile.ReadAllText(Store.FileName), 'ret');
  finally
    Store.Free;
  end;
end;

procedure TKeyStoreTests.Empty_Key_Is_Removed;
var
  Store: TStore;
begin
  Store := TStore.Create;
  try
    Store.FileName := TPath.Combine(FFolder, 'k.json');
    Store.SaveApiKey('a', 'x');
    Store.SaveApiKey('a', '');
    Assert.AreEqual('{}', TFile.ReadAllText(Store.FileName));
  finally
    Store.Free;
  end;
end;

procedure TKeyStoreTests.Key_For_The_Whole_Machine_Is_Encrypted_Again;
var
  Store: TStore;
  Plain, Cipher: TBytes;
  Given, Made: TBlob;
  Old, New: string;
begin
  // As the former version did it: CRYPTPROTECT_LOCAL_MACHINE and no description
  Plain := TEncoding.UTF8.GetBytes('old');
  Given.Size := Length(Plain);
  Given.Data := Pointer(Plain);
  Win32Check(CryptProtectData(Given, nil, nil, nil, nil, 4, Made));
  SetLength(Cipher, Made.Size);
  Move(Made.Data^, Cipher[0], Made.Size);
  LocalFree(HLOCAL(Made.Data));
  Old := TNetEncoding.Base64String.EncodeBytesToString(Cipher);

  Store := TStore.Create;
  try
    Store.FileName := TPath.Combine(FFolder, 'k.json');
    Store.SaveSetting('a', Old);
    Assert.AreEqual('old', Store.LoadApiKey('a'));
    New := Store.LoadSetting('a');
    Assert.AreNotEqual(Old, New);
    Assert.AreEqual('old', Store.LoadApiKey('a'));
    Assert.AreEqual(New, Store.LoadSetting('a'), 'Only once');
  finally
    Store.Free;
  end;
end;

procedure TKeyStoreTests.Damaged_Store_Is_Not_Overwritten;
var
  Store: TStore;
begin
  Store := TStore.Create;
  try
    Store.FileName := TPath.Combine(FFolder, 'k.json');
    TFile.WriteAllText(Store.FileName, '{"a":');
    Assert.WillRaise(
      procedure
      begin
        Store.SaveApiKey('b', 'x');
      end, Exception);
    Assert.AreEqual('{"a":', TFile.ReadAllText(Store.FileName));
  finally
    Store.Free;
  end;
end;

procedure TKeyStoreTests.Secret_File_Is_For_Few;
var
  Open, Name, Text: string;
begin
  Name := TPath.Combine(FFolder, 'new.pem');
  WriteSecretFile(Name, 'key');
  WriteSecretFile(Name, 'k2');
  Assert.AreEqual('k2', TFile.ReadAllText(Name));
  Assert.AreEqual(2, Integer(TFile.GetSize(Name)), 'No BOM');

  // One that was there already, open to others
  Open := TPath.Combine(FFolder, 'old.pem');
  TFile.WriteAllText(Open, 'key');
  RestrictSecretFile(Open);

  for Text in [Rights(Name), Rights(Open)] do
  begin
    Assert.StartsWith('D:P', Text);
    Assert.AreEqual(4, Integer(Length(Text.Split(['(']))), Text);     // system, administrators, this user
    Assert.DoesNotContain(Text, ';BU)');
    Assert.DoesNotContain(Text, ';WD)');
  end;

  CreateProtectedFolder(TPath.Combine(FFolder, 'sub'));
  Assert.Contains(Rights(TPath.Combine(FFolder, 'sub')), ';BU)');
end;

procedure TKeyStoreTests.Secret_File_Keeps_What_An_Administrator_Gave;
var
  Name, Before: string;
  SD: Pointer;
begin
  Name := TPath.Combine(FFolder, 'live.pem');
  WriteSecretFile(Name, 'key');
  // NS: the network service, for a web server
  Win32Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(PWideChar(Rights(Name) + '(A;;FR;;;NS)'), 1, SD, nil));
  Win32Check(SetFileSecurity(PChar(Name), DACL_SECURITY_INFORMATION or $80000000, SD));
  LocalFree(HLOCAL(SD));
  Before := Rights(Name);
  Assert.Contains(Before, ';NS)');
  WriteSecretFile(Name, 'renewed');
  Assert.AreEqual(Before, Rights(Name));
end;

initialization
  TDUnitX.RegisterTestFixture(TKeyStoreTests);

end.
