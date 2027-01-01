unit ApiKeyStore.Windows;

// Keys are encrypted with DPAPI for the current Windows user, so another account on the
// machine cannot decrypt them. Settings are stored as plain text: do not put secrets there.

interface
{$IFDEF MSWINDOWS}
uses
  System.SysUtils,
  System.Classes,
  System.JSON,
  ApiKeyStore,
  Winapi.Windows;

type
  TWindowsApiKeyStore = class(TApiKeyStore)
  private
    function ProtectData(const Data: TBytes): TBytes;
    function UnprotectData(const ProtectedData: TBytes; out UserScope: Boolean): TBytes;
    function ReadStore: TJSONObject;
    procedure WriteStore(Store: TJSONObject);
    procedure SetValue(const Name, Value: string);
    function GetValue(const Name: string): string;
  protected
    function GetFileName: string; virtual;
  public
    procedure SaveApiKey(const Name, ApiKey: string); override;
    function LoadApiKey(const Name: string): string; override;

    // Saves an Setting with a specified name
    procedure SaveSetting(const Name, Value: string); override;
    function LoadSetting(const Name: string): string; override;
  end;

{$ENDIF}

implementation

{$IFDEF MSWINDOWS}
uses
  System.IOUtils,
  System.NetEncoding;

type
  DATA_BLOB = record
    cbData: DWORD;   // Length of the data in bytes
    pbData: PByte;   // Pointer to the data buffer
  end;
  PDATA_BLOB = ^DATA_BLOB;

const
  CRYPTPROTECT_UI_FORBIDDEN = $1;          // Prevents any user interface prompts

  // Stored with each key. Older versions encrypted for the whole machine and had no
  // description, which is how LoadApiKey recognises a key that it must encrypt again.
  UserScopeDescription = 'ApiKeyStore user scope';

function CryptProtectData(pDataIn: PDATA_BLOB; szDataDescr: LPCWSTR;
  pOptionalEntropy: PDATA_BLOB; pvReserved: Pointer;
  pPromptStruct: Pointer; dwFlags: DWORD;
  pDataOut: PDATA_BLOB): BOOL; stdcall; external 'Crypt32.dll';

function CryptUnprotectData(pDataIn: PDATA_BLOB; ppszDataDescr: PLPWSTR;
  pOptionalEntropy: PDATA_BLOB; pvReserved: Pointer;
  pPromptStruct: Pointer; dwFlags: DWORD;
  pDataOut: PDATA_BLOB): BOOL; stdcall; external 'Crypt32.dll';

{ TWindowsApiKeyStore }

function TWindowsApiKeyStore.GetFileName: string;
begin
  Result := TPath.Combine(TPath.GetDocumentsPath, 'ApiKeys.json');
end;

function TWindowsApiKeyStore.ProtectData(const Data: TBytes): TBytes;
var
  DataIn, DataOut: DATA_BLOB;
begin
  DataIn.cbData := Length(Data);
  DataIn.pbData := Pointer(Data);

  if not CryptProtectData(@DataIn, UserScopeDescription, nil, nil, nil, CRYPTPROTECT_UI_FORBIDDEN, @DataOut) then
    raise EApiKeyStore.Create('Failed to encrypt data using DPAPI: ' + SysErrorMessage(GetLastError));
  try
    SetLength(Result, DataOut.cbData);
    Move(DataOut.pbData^, Pointer(Result)^, DataOut.cbData);
  finally
    LocalFree(HLOCAL(DataOut.pbData));
  end;
end;

function TWindowsApiKeyStore.UnprotectData(const ProtectedData: TBytes; out UserScope: Boolean): TBytes;
var
  DataIn, DataOut: DATA_BLOB;
  Description: LPWSTR;
begin
  DataIn.cbData := Length(ProtectedData);
  DataIn.pbData := Pointer(ProtectedData);
  Description := nil;

  if not CryptUnprotectData(@DataIn, @Description, nil, nil, nil, CRYPTPROTECT_UI_FORBIDDEN, @DataOut) then
    raise EApiKeyStore.Create('Failed to decrypt data using DPAPI: ' + SysErrorMessage(GetLastError));
  try
    UserScope := (Description <> nil) and (string(Description) = UserScopeDescription);
    SetLength(Result, DataOut.cbData);
    Move(DataOut.pbData^, Pointer(Result)^, DataOut.cbData);
  finally
    FillChar(DataOut.pbData^, DataOut.cbData, 0);
    LocalFree(HLOCAL(DataOut.pbData));
    if Description <> nil then
      LocalFree(HLOCAL(Description));
  end;
end;

// The caller frees the result. A damaged file raises, so that it is never overwritten.
function TWindowsApiKeyStore.ReadStore: TJSONObject;
var
  Value: TJSONValue;
begin
  if not TFile.Exists(GetFileName) then
    Exit(TJSONObject.Create);

  Value := TJSONObject.ParseJSONValue(TFile.ReadAllText(GetFileName, TEncoding.UTF8));
  if not (Value is TJSONObject) then
  begin
    Value.Free;
    raise EApiKeyStore.CreateFmt('The key store %s is damaged', [GetFileName]);
  end;
  Result := TJSONObject(Value);
end;

procedure TWindowsApiKeyStore.WriteStore(Store: TJSONObject);
var
  TempName: string;
begin
  // Written beside the store and then moved over it, so a failure leaves the old one intact
  TempName := GetFileName + '.tmp';
  TFile.WriteAllText(TempName, Store.ToJSON);
  if not MoveFileEx(PChar(TempName), PChar(GetFileName), MOVEFILE_REPLACE_EXISTING or MOVEFILE_WRITE_THROUGH) then
  begin
    var Error := GetLastError;
    DeleteFile(PChar(TempName));
    RaiseLastOSError(Error);
  end;
end;

procedure TWindowsApiKeyStore.SetValue(const Name, Value: string);
var
  Store: TJSONObject;
begin
  if Name = '' then
    raise EApiKeyStore.Create('A name is required');

  Store := ReadStore;
  try
    Store.RemovePair(Name).Free;
    if Value <> '' then
      Store.AddPair(Name, Value);
    WriteStore(Store);
  finally
    FreeAndNil(Store);
  end;
end;

function TWindowsApiKeyStore.GetValue(const Name: string): string;
var
  Store: TJSONObject;
  Value: TJSONValue;
begin
  Result := '';
  if Name = '' then
    Exit;

  Store := ReadStore;
  try
    Value := Store.GetValue(Name);
    if Value <> nil then
      Result := Value.Value;
  finally
    FreeAndNil(Store);
  end;
end;

procedure TWindowsApiKeyStore.SaveApiKey(const Name, ApiKey: string);
begin
  if ApiKey = '' then
    SetValue(Name, '')
  else
    SetValue(Name, TNetEncoding.Base64String.EncodeBytesToString(ProtectData(TEncoding.UTF8.GetBytes(ApiKey))));
end;

function TWindowsApiKeyStore.LoadApiKey(const Name: string): string;
var
  Stored: string;
  UserScope: Boolean;
begin
  Stored := GetValue(Name);
  if Stored = '' then
    Exit('');

  Result := TEncoding.UTF8.GetString(UnprotectData(TNetEncoding.Base64String.DecodeStringToBytes(Stored), UserScope));

  if not UserScope then
    try
      SaveApiKey(Name, Result);
    except
      // The key itself is good; encrypting it again is tried at the next load
    end;
end;

procedure TWindowsApiKeyStore.SaveSetting(const Name, Value: string);
begin
  SetValue(Name, Value);
end;

function TWindowsApiKeyStore.LoadSetting(const Name: string): string;
begin
  Result := GetValue(Name);
end;

{$ENDIF}

end.
