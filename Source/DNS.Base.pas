unit DNS.Base;

interface

uses
  System.SysUtils,
  System.Classes,
  System.Generics.Collections,
  System.JSON,
  REST.Client,
  REST.Types,
  REST.Authenticator.Basic,
  IPPeerClient,
  REST.Response.Adapter;

type
  // DNS record types enum
  TDNSRecordType = (
    drtA,         // IPv4 address
    drtAAAA,      // IPv6 address
    drtCNAME,     // Canonical name
    drtMX,        // Mail exchange
    drtTXT,       // Text record
    drtNS,        // Name server
    drtSOA,       // Start of authority
    drtSRV,       // Service record
    drtPTR,       // Pointer record
    drtCAA        // Certification Authority Authorization
  );

  // DNS record data structure
  TDNSRecord = class
  private
    FId: string;
    FName: string;
    FRecordType: TDNSRecordType;
    FValue: string;
    FTTL: Integer;
    FPriority: Integer;  // For MX and SRV records
    FWeight: Integer;     // For SRV records
    FPort: Integer;       // For SRV records
    FFlags: Integer;      // For CAA records
    FTag: string;         // For CAA records
  public
    constructor Create;

    property Id: string read FId write FId;
    property Name: string read FName write FName;
    property RecordType: TDNSRecordType read FRecordType write FRecordType;
    property Value: string read FValue write FValue;
    property TTL: Integer read FTTL write FTTL;
    property Priority: Integer read FPriority write FPriority;
    property Weight: Integer read FWeight write FWeight;
    property Port: Integer read FPort write FPort;
    property Flags: Integer read FFlags write FFlags;
    property Tag: string read FTag write FTag;

    function Clone: TDNSRecord;
    function ToJSON: TJSONObject; virtual;
    procedure FromJSON(AJson: TJSONObject); virtual;
  end;

  // DNS Zone/Domain information
  TDNSZone = class
  private
    FId: string;
    FDomain: string;
    FCreatedAt: TDateTime;
    FUpdatedAt: TDateTime;
    FNameServers: TStringList;
  public
    constructor Create;
    destructor Destroy; override;
    function Clone: TDNSZone; virtual;

    property Id: string read FId write FId;
    property Domain: string read FDomain write FDomain;
    property CreatedAt: TDateTime read FCreatedAt write FCreatedAt;
    property UpdatedAt: TDateTime read FUpdatedAt write FUpdatedAt;
    property NameServers: TStringList read FNameServers;
  end;

  // Base exception for DNS operations
  EDNSException = class(Exception);
  EDNSAuthException = class(EDNSException);
  EDNSRecordNotFound = class(EDNSException);
  EDNSZoneNotFound = class(EDNSException);
  EDNSAPIException = class(EDNSException);

  // Forward declaration
  TBaseDNSProvider = class;

  // Event types for async operations
  TDNSOperationEvent = procedure(Sender: TObject; const Success: Boolean;
    const ErrorMessage: string) of object;
  TDNSRecordsEvent = procedure(Sender: TObject; const Records: TObjectList<TDNSRecord>) of object;

  // Base DNS Provider class
  TBaseDNSProvider = class abstract
  protected
    FApiKey: string;
    FApiSecret: string;
    FBaseUrl: string;
    FRestClient: TRESTClient;
    FRestRequest: TRESTRequest;
    FRestResponse: TRESTResponse;
    FTimeout: Integer;
    FLastError: string;
    FRateLimitRemaining: Integer;
    FRateLimitReset: TDateTime;
  protected
    function GetRecordTypeString(AType: TDNSRecordType): string; virtual;
    function ParseRecordType(const ATypeStr: string): TDNSRecordType; virtual;
    // False for a type that TDNSRecordType lacks (HTTPS, TLSA...), which ParseRecordType takes for an A record
    class function IsKnownRecordType(const ATypeStr: string): Boolean; static;
    class function HasKnownRecordType(AJson: TJSONObject; const AField: string = 'type'): Boolean; static;
    // For what becomes part of a URL path: raises when it is empty or would lead to another path
    class procedure CheckPathPart(const AValue, AWhat: string); static;

    // REST helper methods
    function ExecuteRequest(const AMethod: TRESTRequestMethod;
      const AResource: string; APayload: TJSONObject = nil): TJSONValue; virtual;
    procedure ConfigureRequest(const AMethod: TRESTRequestMethod;
      const AResource: string); virtual;
    procedure SetAuthHeaders; virtual; abstract;
    procedure HandleRateLimiting; virtual;
    procedure CheckResponse; virtual;

    // Provider-specific JSON parsing
    function ParseRecord(AJson: TJSONObject): TDNSRecord; virtual; abstract;
    function RecordToJSON(ARecord: TDNSRecord): TJSONObject; virtual; abstract;
    function ParseZone(AJson: TJSONObject): TDNSZone; virtual; abstract;
  public
    constructor Create(const AApiKey: string; const AApiSecret: string = ''); virtual;
    destructor Destroy; override;

    // Zone/Domain operations
    function ListZones: TObjectList<TDNSZone>; virtual; abstract;
    function GetZone(const ADomain: string): TDNSZone; virtual; abstract;
    function CreateZone(const ADomain: string): TDNSZone; virtual; abstract;
    function DeleteZone(const ADomain: string): Boolean; virtual; abstract;

    // DNS Record operations
    function ListRecords(const ADomain: string; ARecordType: TDNSRecordType = drtA): TObjectList<TDNSRecord>; virtual; abstract;
    function GetRecord(const ADomain, ARecordId: string): TDNSRecord; virtual; abstract;
    function CreateRecord(const ADomain: string; ARecord: TDNSRecord): TDNSRecord; virtual; abstract;
    function UpdateRecord(const ADomain: string; ARecord: TDNSRecord): Boolean; virtual; abstract;
    function DeleteRecord(const ADomain, ARecordId: string): Boolean; virtual; abstract;

    // Bulk operations (optional implementation)
    function CreateRecordsBulk(const ADomain: string; ARecords: TObjectList<TDNSRecord>): Boolean; virtual;
    function DeleteRecordsBulk(const ADomain: string; ARecordIds: TArray<string>): Boolean; virtual;

    // Validation methods
    function ValidateRecord(ARecord: TDNSRecord): Boolean; virtual;
    function ValidateDomain(const ADomain: string): Boolean; virtual;

    // Provider capabilities
    function SupportsRecordType(AType: TDNSRecordType): Boolean; virtual;
    function GetMaxTTL: Integer; virtual;
    function GetMinTTL: Integer; virtual;

    property ApiKey: string read FApiKey write FApiKey;
    property ApiSecret: string read FApiSecret write FApiSecret;
    property BaseUrl: string read FBaseUrl write FBaseUrl;
    property Timeout: Integer read FTimeout write FTimeout;
    property LastError: string read FLastError;
    property RateLimitRemaining: Integer read FRateLimitRemaining;
    property RateLimitReset: TDateTime read FRateLimitReset;
  end;

  // All the values that a name has for one type. Some providers know only these, and have no
  // ids for single values.
  TDNSRecordSet = record
    Name: string;              // whole, without a dot at the end
    TypeName: string;          // as the provider calls it; it may be one that TDNSRecordType lacks
    TTL: Integer;
    Values: TArray<string>;    // as in a zone file: '10 mail.example.com.' or '"some text"'
    Locked: Boolean;           // an alias or a routing policy: to be shown, but not changed here
    Extra: string;             // for the provider's own use
    Version: string;           // for the provider's own use
    function IsSame(const AOther: TDNSRecordSet): Boolean;
  end;

  // For those providers. A record's id is TYPE/name/hash of its value, so it always means that
  // one value; the id changes with the value, and UpdateRecord puts the new one in the record.
  // The other values of the name are kept whatever is done to one of them.
  TRecordSetDNSProvider = class abstract(TBaseDNSProvider)
  protected
    // AName and AType may be empty, for all
    function LoadSets(const AZone: TDNSZone; const AName, AType: string): TArray<TDNSRecordSet>; virtual; abstract;
    // ARemove are sets as LoadSets gave them. One that is in both lists is replaced.
    procedure ApplyChange(const AZone: TDNSZone; const ARemove, AAdd: TArray<TDNSRecordSet>); virtual; abstract;
    // What a record of this provider has for a name
    function ShownName(const AFullName, AZone: string): string; virtual;

    class function FullName(const AName, AZone: string): string; static;
    class function MakeId(const ASet: TDNSRecordSet; const AValue: string): string; static;
    class function ValueHash(const AType, AValue: string): string; static;
    class function ToZoneValue(ARecord: TDNSRecord): string; static;
    class procedure FromZoneValue(const AValue: string; ARecord: TDNSRecord); static;
    class function QuoteText(const AText: string): string; static;
    class function UnquoteText(const AText: string): string; static;

    function FindSet(const AZone: TDNSZone; const AName, AType: string; out ASet: TDNSRecordSet): Boolean;
    procedure FindValue(const AZone: TDNSZone; const AId: string; out ASet: TDNSRecordSet; out AIndex: Integer);
    function ToRecord(const ASet: TDNSRecordSet; AIndex: Integer; const AZone: string): TDNSRecord;
    function ListSets(const ADomain, AType: string): TObjectList<TDNSRecord>;

    function ParseRecord(AJson: TJSONObject): TDNSRecord; override;
    function RecordToJSON(ARecord: TDNSRecord): TJSONObject; override;
  public
    function ListRecords(const ADomain: string; ARecordType: TDNSRecordType = drtA): TObjectList<TDNSRecord>; override;
    function GetRecord(const ADomain, ARecordId: string): TDNSRecord; override;
    // Adds a value to those that the name has
    function CreateRecord(const ADomain: string; ARecord: TDNSRecord): TDNSRecord; override;
    // Changes the value with the record's id. The TTL is that of the whole set.
    function UpdateRecord(const ADomain: string; ARecord: TDNSRecord): Boolean; override;
    function DeleteRecord(const ADomain, ARecordId: string): Boolean; override;
  end;

  // Helper class for DNS record validation
  TDNSValidator = class
  public
    class function IsValidIPv4(const AValue: string): Boolean;
    class function IsValidIPv6(const AValue: string): Boolean;
    class function IsValidDomain(const ADomain: string): Boolean;
    class function IsValidHostname(const AHostname: string): Boolean;
    class function ValidateRecordValue(ARecord: TDNSRecord): Boolean;
  end;

implementation

uses
  System.RegularExpressions,
  System.Character,
  System.DateUtils,
  System.Hash,
  System.StrUtils,
  System.TypInfo;

{ TDNSRecord }

constructor TDNSRecord.Create;
begin
  inherited;
  FTTL := 3600; // Default 1 hour
  FPriority := 10; // Default priority for MX
end;

function TDNSRecord.Clone: TDNSRecord;
begin
  Result := TDNSRecord.Create;
  Result.FId := FId;
  Result.FName := FName;
  Result.FRecordType := FRecordType;
  Result.FValue := FValue;
  Result.FTTL := FTTL;
  Result.FPriority := FPriority;
  Result.FWeight := FWeight;
  Result.FPort := FPort;
  Result.FFlags := FFlags;
  Result.FTag := FTag;
end;

function TDNSRecord.ToJSON: TJSONObject;
begin
  Result := TJSONObject.Create;
  try
    Result.AddPair('id', FId);
    Result.AddPair('name', FName);
    Result.AddPair('type', GetEnumName(TypeInfo(TDNSRecordType), Ord(FRecordType)));
    Result.AddPair('value', FValue);
    Result.AddPair('ttl', TJSONNumber.Create(FTTL));

    if FRecordType in [drtMX, drtSRV] then
      Result.AddPair('priority', TJSONNumber.Create(FPriority));

    if FRecordType = drtSRV then
    begin
      Result.AddPair('weight', TJSONNumber.Create(FWeight));
      Result.AddPair('port', TJSONNumber.Create(FPort));
    end;

    if FRecordType = drtCAA then
    begin
      Result.AddPair('flags', TJSONNumber.Create(FFlags));
      Result.AddPair('tag', FTag);
    end;
  except
    FreeAndNil(Result);
    raise;
  end;
end;

procedure TDNSRecord.FromJSON(AJson: TJSONObject);
var
  LTypeStr: string;
begin
  AJson.TryGetValue<string>('id', FId);
  AJson.TryGetValue<string>('name', FName);
  AJson.TryGetValue<string>('value', FValue);
  AJson.TryGetValue<Integer>('ttl', FTTL);
  AJson.TryGetValue<Integer>('priority', FPriority);
  AJson.TryGetValue<Integer>('weight', FWeight);
  AJson.TryGetValue<Integer>('port', FPort);
  AJson.TryGetValue<Integer>('flags', FFlags);
  AJson.TryGetValue<string>('tag', FTag);

  if AJson.TryGetValue<string>('type', LTypeStr) then
  begin
    // Parse type string to enum - provider specific implementation may override
  end;
end;

{ TDNSZone }

function TDNSZone.Clone: TDNSZone;
begin
  Result := TDNSZone.Create;
  Result.Id := Self.Id;
  Result.Domain := Self.Domain;
  Result.CreatedAt := Self.CreatedAt;
  Result.UpdatedAt := Self.UpdatedAt;
  Result.NameServers.Assign(Self.NameServers);
end;

constructor TDNSZone.Create;
begin
  inherited;
  FNameServers := TStringList.Create;
end;

destructor TDNSZone.Destroy;
begin
  FreeAndNil(FNameServers);
  inherited;
end;

{ TBaseDNSProvider }

constructor TBaseDNSProvider.Create(const AApiKey: string; const AApiSecret: string);
begin
  inherited Create;
  FApiKey := AApiKey;
  FApiSecret := AApiSecret;

  // Create REST components
  FRestClient := TRESTClient.Create(nil);
  FRestResponse := TRESTResponse.Create(nil);
  FRestRequest := TRESTRequest.Create(nil);

  // Configure REST components
  FRestRequest.Client := FRestClient;
  FRestRequest.Response := FRestResponse;
  FRestRequest.Accept := 'application/json';

  // Set default timeout
  FTimeout := 30000;
  FRestClient.ConnectTimeout := FTimeout;
  FRestClient.ReadTimeout := FTimeout;
end;

destructor TBaseDNSProvider.Destroy;
begin
  FreeAndNil(FRestRequest);
  FreeAndNil(FRestResponse);
  FreeAndNil(FRestClient);
  inherited;
end;

procedure TBaseDNSProvider.ConfigureRequest(const AMethod: TRESTRequestMethod;
  const AResource: string);
begin
  FRestRequest.Method := AMethod;
  FRestRequest.Resource := AResource;
  FRestRequest.Params.Clear;
end;

function TBaseDNSProvider.ExecuteRequest(const AMethod: TRESTRequestMethod;
  const AResource: string; APayload: TJSONObject): TJSONValue;
begin
  Result := nil;
  FLastError := '';

  try
    // Configure the request
    ConfigureRequest(AMethod, AResource);

    // Ensure prior request body is cleared
    FRestRequest.ClearBody;

    // Add payload if present
    if Assigned(APayload) then
      FRestRequest.AddBody(APayload, TRESTObjectOwnership.ooApp);

    // Set authentication headers (some providers sign payload)
    SetAuthHeaders;

    // Execute the request
    FRestRequest.Execute;

    // Handle rate limiting
    HandleRateLimiting;

    // Check response status
    CheckResponse;

    // Parse JSON response if present
    if (FRestResponse.Content <> '') and
       (FRestResponse.StatusCode <> 204) then  // 204 No Content
    begin
      Result := TJSONValue.ParseJSONValue(FRestResponse.Content);
    end;
  except
    on E: Exception do
    begin
      FreeAndNil(Result);
      FLastError := E.Message;
      raise;
    end;
  end;
end;

procedure TBaseDNSProvider.CheckResponse;
begin
  if FRestResponse.StatusCode >= 400 then
  begin
    FLastError := Format('HTTP %d: %s',
      [FRestResponse.StatusCode, FRestResponse.StatusText]);

    if FRestResponse.Content <> '' then
      FLastError := FLastError + ' - ' + FRestResponse.Content;

    case FRestResponse.StatusCode of
      401, 403: raise EDNSAuthException.Create(FLastError);
      404: raise EDNSRecordNotFound.Create(FLastError);
    else
      raise EDNSAPIException.Create(FLastError);
    end;
  end;
end;

procedure TBaseDNSProvider.HandleRateLimiting;
var
  LRemaining, LReset: string;
begin
  // Check for rate limiting headers (common patterns)
  LRemaining := FRestResponse.Headers.Values['X-RateLimit-Remaining'];
  if LRemaining = '' then
    LRemaining := FRestResponse.Headers.Values['X-Ratelimit-Remaining'];

  LReset := FRestResponse.Headers.Values['X-RateLimit-Reset'];
  if LReset = '' then
    LReset := FRestResponse.Headers.Values['X-Ratelimit-Reset'];

  if LRemaining <> '' then
    FRateLimitRemaining := StrToIntDef(LRemaining, -1);

  if LReset <> '' then
    FRateLimitReset := UnixToDateTime(StrToInt64Def(LReset, 0));
end;

function TBaseDNSProvider.GetRecordTypeString(AType: TDNSRecordType): string;
const
  RecordTypeStrings: array[TDNSRecordType] of string = (
    'A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'SRV', 'PTR', 'CAA'
  );
begin
  Result := RecordTypeStrings[AType];
end;

function TBaseDNSProvider.ParseRecordType(const ATypeStr: string): TDNSRecordType;
begin
  if SameText(ATypeStr, 'A') then Result := drtA
  else if SameText(ATypeStr, 'AAAA') then Result := drtAAAA
  else if SameText(ATypeStr, 'CNAME') then Result := drtCNAME
  else if SameText(ATypeStr, 'MX') then Result := drtMX
  else if SameText(ATypeStr, 'TXT') then Result := drtTXT
  else if SameText(ATypeStr, 'NS') then Result := drtNS
  else if SameText(ATypeStr, 'SOA') then Result := drtSOA
  else if SameText(ATypeStr, 'SRV') then Result := drtSRV
  else if SameText(ATypeStr, 'PTR') then Result := drtPTR
  else if SameText(ATypeStr, 'CAA') then Result := drtCAA
  else Result := drtA; // Default
end;

class function TBaseDNSProvider.IsKnownRecordType(const ATypeStr: string): Boolean;
begin
  Result := MatchText(ATypeStr, ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'SRV', 'PTR', 'CAA']);
end;

class function TBaseDNSProvider.HasKnownRecordType(AJson: TJSONObject; const AField: string): Boolean;
var
  LType: string;
begin
  Result := AJson.TryGetValue<string>(AField, LType) and IsKnownRecordType(LType);
end;

class procedure TBaseDNSProvider.CheckPathPart(const AValue, AWhat: string);
var
  C: Char;
begin
  if Trim(AValue) = '' then
    raise EDNSException.CreateFmt('The %s is missing', [AWhat]);
  for C in AValue do
    if (C <= ' ') or CharInSet(C, ['/', '\', '?', '#', '&', '%', '"', '<', '>']) then
      raise EDNSException.CreateFmt('The %s "%s" has a character that is not allowed', [AWhat, AValue]);
  if (AValue = '.') or (AValue = '..') then
    raise EDNSException.CreateFmt('The %s "%s" is not allowed', [AWhat, AValue]);
end;

function TBaseDNSProvider.CreateRecordsBulk(const ADomain: string; ARecords: TObjectList<TDNSRecord>): Boolean;
var
  LRecord: TDNSRecord;
begin
  // Default implementation: create records one by one
  Result := True;
  for LRecord in ARecords do
  begin
    try
      CreateRecord(ADomain, LRecord).Free;
    except
      Result := False;
      raise;
    end;
  end;
end;

function TBaseDNSProvider.DeleteRecordsBulk(const ADomain: string; ARecordIds: TArray<string>): Boolean;
var
  LId: string;
begin
  // Default implementation: delete records one by one
  Result := True;
  for LId in ARecordIds do
  begin
    try
      DeleteRecord(ADomain, LId);
    except
      Result := False;
      raise;
    end;
  end;
end;

function TBaseDNSProvider.ValidateRecord(ARecord: TDNSRecord): Boolean;
begin
  Result := TDNSValidator.ValidateRecordValue(ARecord);
end;

function TBaseDNSProvider.ValidateDomain(const ADomain: string): Boolean;
begin
  Result := TDNSValidator.IsValidDomain(ADomain);
end;

function TBaseDNSProvider.SupportsRecordType(AType: TDNSRecordType): Boolean;
begin
  // Default: support common types
  Result := AType in [drtA, drtAAAA, drtCNAME, drtMX, drtTXT, drtNS];
end;

function TBaseDNSProvider.GetMaxTTL: Integer;
begin
  Result := 86400; // 24 hours default
end;

function TBaseDNSProvider.GetMinTTL: Integer;
begin
  Result := 60; // 1 minute default
end;

{ TDNSRecordSet }

function TDNSRecordSet.IsSame(const AOther: TDNSRecordSet): Boolean;
begin
  Result := SameText(Name, AOther.Name) and SameText(TypeName, AOther.TypeName);
end;

{ TRecordSetDNSProvider }

class function TRecordSetDNSProvider.FullName(const AName, AZone: string): string;
var
  LName, LZone: string;
  C: Char;
begin
  LZone := AZone.Trim.TrimRight(['.']).ToLower;
  LName := AName.Trim.TrimRight(['.']).ToLower;
  for C in LName do
    if (C <= ' ') or CharInSet(C, ['?', '#', '&', '%', '"', '<', '>']) then
      raise EDNSException.CreateFmt('The record name "%s" has a character that is not allowed', [AName]);

  if (LName = '') or (LName = '@') or (LName = LZone) then
    Result := LZone
  else if LName.EndsWith('.' + LZone) then
    Result := LName
  else
    Result := LName + '.' + LZone;
end;

function TRecordSetDNSProvider.ShownName(const AFullName, AZone: string): string;
begin
  Result := AFullName;
end;

class function TRecordSetDNSProvider.MakeId(const ASet: TDNSRecordSet; const AValue: string): string;
begin
  Result := ASet.TypeName + '/' + ASet.Name + '/' + ValueHash(ASet.TypeName, AValue);
end;

// An IPv6 address without '::' and without zeros that lead a group
function WholeIPv6(const AText: string): string;
var
  LSides, LLeft, LRight: TArray<string>;
  LGroup: string;
  I: Integer;
begin
  LSides := AText.Split(['::']);
  LLeft := LSides[0].Split([':']);
  LRight := nil;
  if Length(LSides) = 2 then
  begin
    LRight := LSides[1].Split([':']);
    for I := Length(LLeft) + Length(LRight) to 7 do
      LLeft := LLeft + ['0'];
  end;
  Result := '';
  for LGroup in LLeft + LRight do
    Result := Result + ':' + IfThen(LGroup.TrimLeft(['0']) = '', '0', LGroup.TrimLeft(['0']));
end;

// The same for a value however it is written: a provider may give it back in another way
class function TRecordSetDNSProvider.ValueHash(const AType, AValue: string): string;
var
  LText, LPart: string;
begin
  if SameText(AType, 'TXT') then
    LText := UnquoteText(AValue)
  else if SameText(AType, 'CAA') then
    LText := AValue.Replace('"', '')
  else if SameText(AType, 'AAAA') then
    LText := WholeIPv6(AValue.ToLower)
  else
  begin
    LText := '';
    for LPart in AValue.ToLower.Split([' '], TStringSplitOptions.ExcludeEmpty) do
      LText := LText + ' ' + LPart.TrimRight(['.']);
  end;
  Result := THashSHA2.GetHashString(LText).Substring(0, 16);
end;

class function TRecordSetDNSProvider.QuoteText(const AText: string): string;
var
  LPiece, LOne: string;
  I, LSize, LOneSize: Integer;
begin
  Result := '';
  LPiece := '';
  LSize := 0;
  I := 1;
  while I <= Length(AText) do
  begin
    LOne := AText[I];
    if AText[I].IsHighSurrogate and (I < Length(AText)) then
      LOne := LOne + AText[I + 1];
    Inc(I, Length(LOne));

    // A string in a TXT record has 255 bytes at most
    LOneSize := TEncoding.UTF8.GetByteCount(LOne);
    if LSize + LOneSize > 255 then
    begin
      Result := Result + '"' + LPiece + '" ';
      LPiece := '';
      LSize := 0;
    end;
    if (LOne = '"') or (LOne = '\') then
      LPiece := LPiece + '\';
    LPiece := LPiece + LOne;
    Inc(LSize, LOneSize);
  end;
  Result := Result + '"' + LPiece + '"';
end;

// The strings of a TXT record joined. A '\' with digits is left: what they are differs by provider.
class function TRecordSetDNSProvider.UnquoteText(const AText: string): string;
var
  I: Integer;
  LInside: Boolean;
begin
  if not AText.StartsWith('"') then
    Exit(AText);
  Result := '';
  LInside := False;
  I := 1;
  while I <= Length(AText) do
  begin
    if AText[I] = '"' then
      LInside := not LInside
    else if LInside then
    begin
      if (AText[I] = '\') and (I < Length(AText)) and not CharInSet(AText[I + 1], ['0' .. '9']) then
        Inc(I);
      Result := Result + AText[I];
    end;
    Inc(I);
  end;
end;

class function TRecordSetDNSProvider.ToZoneValue(ARecord: TDNSRecord): string;

  function Host: string;
  begin
    Result := ARecord.Value.Trim.TrimRight(['.']) + '.';
  end;

begin
  case ARecord.RecordType of
    drtMX:
      Result := Format('%d %s', [ARecord.Priority, Host]);
    drtSRV:
      Result := Format('%d %d %d %s', [ARecord.Priority, ARecord.Weight, ARecord.Port, Host]);
    drtCAA:
      Result := Format('%d %s %s', [ARecord.Flags, ARecord.Tag, QuoteText(ARecord.Value.Trim(['"']))]);
    drtCNAME, drtNS, drtPTR:
      Result := Host;
    drtTXT:
      if (Length(ARecord.Value) >= 2) and ARecord.Value.StartsWith('"') and ARecord.Value.EndsWith('"') then
        Result := ARecord.Value              // in quotes already
      else
        Result := QuoteText(ARecord.Value);
  else
    Result := ARecord.Value.Trim;
  end;
end;

class procedure TRecordSetDNSProvider.FromZoneValue(const AValue: string; ARecord: TDNSRecord);
var
  LParts: TArray<string>;
  I: Integer;

  function Host(const AText: string): string;
  begin
    Result := AText.TrimRight(['.']);
    if Result = '' then
      Result := AText;             // '.' says that there is none
  end;

begin
  ARecord.Value := AValue;
  LParts := AValue.Split([' '], TStringSplitOptions.ExcludeEmpty);
  case ARecord.RecordType of
    drtMX:
      if Length(LParts) = 2 then
      begin
        ARecord.Priority := StrToIntDef(LParts[0], 0);
        ARecord.Value := Host(LParts[1]);
      end;
    drtSRV:
      if Length(LParts) = 4 then
      begin
        ARecord.Priority := StrToIntDef(LParts[0], 0);
        ARecord.Weight := StrToIntDef(LParts[1], 0);
        ARecord.Port := StrToIntDef(LParts[2], 0);
        ARecord.Value := Host(LParts[3]);
      end;
    drtCAA:
      if Length(LParts) >= 3 then
      begin
        ARecord.Flags := StrToIntDef(LParts[0], 0);
        ARecord.Tag := LParts[1];
        ARecord.Value := UnquoteText(AValue.Substring(AValue.IndexOf(' ', AValue.IndexOf(' ') + 1) + 1));
      end;
    drtCNAME, drtNS, drtPTR:
      ARecord.Value := Host(AValue);
    drtTXT:
      begin
        // With '\' and digits it stays as it is, so that it can go back unchanged
        for I := 1 to Length(AValue) - 1 do
          if (AValue[I] = '\') and CharInSet(AValue[I + 1], ['0' .. '9']) then
            Exit;
        ARecord.Value := UnquoteText(AValue);
      end;
  end;
end;

// ASet has the name and type even when there is no such set
function TRecordSetDNSProvider.FindSet(const AZone: TDNSZone; const AName, AType: string; out ASet: TDNSRecordSet): Boolean;
var
  LSet: TDNSRecordSet;
begin
  Result := False;
  ASet := Default(TDNSRecordSet);
  ASet.Name := AName;
  ASet.TypeName := AType;
  for LSet in LoadSets(AZone, AName, AType) do
    if LSet.IsSame(ASet) then
    begin
      if LSet.Locked or Result then
        raise EDNSException.CreateFmt('The %s record of %s is an alias or has a routing policy, and cannot be changed here',
          [AType, AName]);
      ASet := LSet;
      Result := True;
    end;
end;

procedure TRecordSetDNSProvider.FindValue(const AZone: TDNSZone; const AId: string; out ASet: TDNSRecordSet; out AIndex: Integer);
var
  LFirst, LLast, I, LFound: Integer;
  LType, LName, LHash: string;
  LSet: TDNSRecordSet;
begin
  if AId.Trim = '' then
    raise EDNSException.Create('The record id is missing');

  // TYPE/name/hash; or, as in older versions, TYPE/name or only the name
  LType := '';
  LName := AId;
  LHash := '';
  if AId.StartsWith('/') then          // Azure's own id, which ends in TYPE/name
    LName := AId.Substring(AId.LastIndexOf('/', AId.LastIndexOf('/') - 1) + 1);
  LFirst := LName.IndexOf('/');
  if (LFirst > 0) and IsKnownRecordType(LName.Substring(0, LFirst)) then
  begin
    LType := LName.Substring(0, LFirst).ToUpper;
    LName := LName.Substring(LFirst + 1);
    LLast := LName.LastIndexOf('/');
    if (LLast >= 0) and (Length(LName) - LLast - 1 = 16) then
    begin
      LHash := LName.Substring(LLast + 1);
      LName := LName.Substring(0, LLast);
    end;
  end;
  LName := FullName(LName, AZone.Domain);

  if LType = '' then
  begin
    LFound := 0;
    for LSet in LoadSets(AZone, LName, '') do
      if SameText(LSet.Name, LName) then
      begin
        LType := LSet.TypeName;
        Inc(LFound);
      end;
    if LFound > 1 then
      raise EDNSException.CreateFmt('%s has records of several types. Use the id that ListRecords gives', [LName]);
  end;

  if (LType = '') or not FindSet(AZone, LName, LType, ASet) then
    raise EDNSRecordNotFound.Create('Record not found: ' + AId);

  AIndex := -1;
  if LHash = '' then
  begin
    if Length(ASet.Values) <> 1 then
      raise EDNSException.CreateFmt('%s has several %s records. Use the id that ListRecords gives', [LName, LType]);
    AIndex := 0;
  end
  else
    for I := 0 to High(ASet.Values) do
      if SameText(ValueHash(LType, ASet.Values[I]), LHash) then
        AIndex := I;
  if AIndex < 0 then
    raise EDNSRecordNotFound.Create('Record not found, or changed since it was listed: ' + AId);
end;

// AIndex: -1 for a set without values, as an alias is
function TRecordSetDNSProvider.ToRecord(const ASet: TDNSRecordSet; AIndex: Integer; const AZone: string): TDNSRecord;
var
  LValue: string;
begin
  LValue := '';
  if AIndex >= 0 then
    LValue := ASet.Values[AIndex];
  Result := TDNSRecord.Create;
  try
    Result.Id := MakeId(ASet, LValue);
    Result.Name := ShownName(ASet.Name, AZone);
    Result.RecordType := ParseRecordType(ASet.TypeName);
    Result.TTL := ASet.TTL;
    FromZoneValue(LValue, Result);
  except
    FreeAndNil(Result);
    raise;
  end;
end;

function TRecordSetDNSProvider.ListSets(const ADomain, AType: string): TObjectList<TDNSRecord>;
var
  LZone: TDNSZone;
  LSet: TDNSRecordSet;
  I: Integer;
begin
  Result := TObjectList<TDNSRecord>.Create(True);
  try
    LZone := GetZone(ADomain);
    try
      for LSet in LoadSets(LZone, '', AType) do
        if IsKnownRecordType(LSet.TypeName) and ((AType = '') or SameText(LSet.TypeName, AType)) then
        begin
          if LSet.Values = nil then
            Result.Add(ToRecord(LSet, -1, LZone.Domain));
          for I := 0 to High(LSet.Values) do
            Result.Add(ToRecord(LSet, I, LZone.Domain));
        end;
    finally
      FreeAndNil(LZone);
    end;
  except
    FreeAndNil(Result);
    raise;
  end;
end;

function TRecordSetDNSProvider.ListRecords(const ADomain: string; ARecordType: TDNSRecordType): TObjectList<TDNSRecord>;
begin
  if ARecordType = drtA then
    Result := ListSets(ADomain, '')              // drtA stands for all
  else
    Result := ListSets(ADomain, GetRecordTypeString(ARecordType));
end;

function TRecordSetDNSProvider.GetRecord(const ADomain, ARecordId: string): TDNSRecord;
var
  LZone: TDNSZone;
  LSet: TDNSRecordSet;
  LIndex: Integer;
begin
  LZone := GetZone(ADomain);
  try
    FindValue(LZone, ARecordId, LSet, LIndex);
    Result := ToRecord(LSet, LIndex, LZone.Domain);
  finally
    FreeAndNil(LZone);
  end;
end;

// Puts AValue in ASet, unless it is there
procedure AddValue(var ASet: TDNSRecordSet; const AValue: string);
var
  LValue: string;
begin
  for LValue in ASet.Values do
    if TRecordSetDNSProvider.ValueHash(ASet.TypeName, LValue) = TRecordSetDNSProvider.ValueHash(ASet.TypeName, AValue) then
      Exit;
  if (ASet.Values <> nil) and MatchText(ASet.TypeName, ['CNAME', 'SOA']) then
    raise EDNSException.CreateFmt('%s has a %s record already, and can have only one', [ASet.Name, ASet.TypeName]);
  ASet.Values := ASet.Values + [AValue];
end;

// A copy: a dynamic array is shared when the record is assigned
function WithoutValue(const ASet: TDNSRecordSet; AIndex: Integer): TDNSRecordSet;
begin
  Result := ASet;
  Result.Values := Copy(ASet.Values, 0, AIndex) + Copy(ASet.Values, AIndex + 1, MaxInt);
end;

function TRecordSetDNSProvider.CreateRecord(const ADomain: string; ARecord: TDNSRecord): TDNSRecord;
var
  LZone: TDNSZone;
  LOld, LNew: TDNSRecordSet;
  LValue: string;
begin
  if not ValidateRecord(ARecord) then
    raise EDNSException.Create('Invalid record');

  LZone := GetZone(ADomain);
  try
    LValue := ToZoneValue(ARecord);
    if FindSet(LZone, FullName(ARecord.Name, LZone.Domain), GetRecordTypeString(ARecord.RecordType), LOld) then
    begin
      LNew := LOld;
      AddValue(LNew, LValue);
      if Length(LNew.Values) > Length(LOld.Values) then
        ApplyChange(LZone, [LOld], [LNew]);
    end
    else
    begin
      LNew := LOld;
      LNew.TTL := ARecord.TTL;
      LNew.Values := [LValue];
      ApplyChange(LZone, [], [LNew]);
    end;

    Result := ARecord.Clone;
    Result.Id := MakeId(LNew, LValue);
    Result.TTL := LNew.TTL;
  finally
    FreeAndNil(LZone);
  end;
end;

function TRecordSetDNSProvider.UpdateRecord(const ADomain: string; ARecord: TDNSRecord): Boolean;
var
  LZone: TDNSZone;
  LOld, LRest, LTarget, LNew: TDNSRecordSet;
  LIndex: Integer;
  LName, LType, LValue: string;
  LRemove, LAdd: TArray<TDNSRecordSet>;
begin
  if not ValidateRecord(ARecord) then
    raise EDNSException.Create('Invalid record');

  LZone := GetZone(ADomain);
  try
    LName := FullName(ARecord.Name, LZone.Domain);
    LType := GetRecordTypeString(ARecord.RecordType);
    LValue := ToZoneValue(ARecord);

    if ARecord.Id <> '' then
      FindValue(LZone, ARecord.Id, LOld, LIndex)
    else if not FindSet(LZone, LName, LType, LOld) then
    begin
      LNew := LOld;
      LNew.TTL := ARecord.TTL;
      LNew.Values := [LValue];
      ApplyChange(LZone, [], [LNew]);
      ARecord.Id := MakeId(LNew, LValue);
      Exit(True);
    end
    else if Length(LOld.Values) <> 1 then
      raise EDNSException.CreateFmt('%s has several %s records. Say which one with its id', [LName, LType])
    else
      LIndex := 0;

    LRest := WithoutValue(LOld, LIndex);
    if SameText(LOld.Name, LName) and SameText(LOld.TypeName, LType) then
    begin
      if (LOld.Values[LIndex] = LValue) and (LOld.TTL = ARecord.TTL) then
        Exit(True);                // nothing to change
      LNew := LRest;
      AddValue(LNew, LValue);
      LNew.TTL := ARecord.TTL;
      LRemove := [LOld];
      LAdd := [LNew];
    end
    else
    begin
      // Another name or type: out of one set and into another
      LRemove := [LOld];
      LAdd := nil;
      if FindSet(LZone, LName, LType, LTarget) then
        LRemove := LRemove + [LTarget];
      LNew := LTarget;
      if LNew.Values = nil then
        LNew.TTL := ARecord.TTL;
      AddValue(LNew, LValue);
      LAdd := [LNew];
      if LRest.Values <> nil then
        LAdd := LAdd + [LRest];
    end;
    ApplyChange(LZone, LRemove, LAdd);
    ARecord.Id := MakeId(LNew, LValue);
    Result := True;
  finally
    FreeAndNil(LZone);
  end;
end;

function TRecordSetDNSProvider.DeleteRecord(const ADomain, ARecordId: string): Boolean;
var
  LZone: TDNSZone;
  LOld, LRest: TDNSRecordSet;
  LIndex: Integer;
begin
  LZone := GetZone(ADomain);
  try
    FindValue(LZone, ARecordId, LOld, LIndex);
    LRest := WithoutValue(LOld, LIndex);
    if LRest.Values = nil then
      ApplyChange(LZone, [LOld], [])
    else
      ApplyChange(LZone, [LOld], [LRest]);
    Result := True;
  finally
    FreeAndNil(LZone);
  end;
end;

function TRecordSetDNSProvider.ParseRecord(AJson: TJSONObject): TDNSRecord;
begin
  raise EDNSException.Create('This provider has record sets, not single records');
end;

function TRecordSetDNSProvider.RecordToJSON(ARecord: TDNSRecord): TJSONObject;
begin
  raise EDNSException.Create('This provider has record sets, not single records');
end;

{ TDNSValidator }

class function TDNSValidator.IsValidIPv4(const AValue: string): Boolean;
var
  LRegex: TRegEx;
  Parts: TArray<string>;
  Part: string;
begin
  LRegex := TRegEx.Create('^(\d{1,3}\.){3}\d{1,3}$');
  Result := LRegex.IsMatch(AValue);
  if Result then
  begin
    // Additional validation for each octet
    Parts := AValue.Split(['.']);
    for Part in Parts do
      if StrToIntDef(Part, -1) > 255 then
        Exit(False);
  end;
end;

class function TDNSValidator.IsValidIPv6(const AValue: string): Boolean;
var
  LRegex: TRegEx;
begin
  // Simplified IPv6 validation
  LRegex := TRegEx.Create('^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$');
  Result := LRegex.IsMatch(AValue);
end;

class function TDNSValidator.IsValidDomain(const ADomain: string): Boolean;
var
  LRegex: TRegEx;
begin
  LRegex := TRegEx.Create(
    '^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\.?$'
  );
  Result := LRegex.IsMatch(ADomain);
end;

class function TDNSValidator.IsValidHostname(const AHostname: string): Boolean;
var
  LRegex: TRegEx;
begin
  if AHostname = '@' then // Root domain
    Exit(True);

  LRegex := TRegEx.Create('^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$');
  Result := LRegex.IsMatch(AHostname);
end;

class function TDNSValidator.ValidateRecordValue(ARecord: TDNSRecord): Boolean;
begin
  Result := False;

  case ARecord.RecordType of
    drtA: Result := IsValidIPv4(ARecord.Value);
    drtAAAA: Result := IsValidIPv6(ARecord.Value);
    drtCNAME, drtNS: Result := IsValidDomain(ARecord.Value);
    drtMX: Result := IsValidDomain(ARecord.Value) and (ARecord.Priority > 0);
    drtTXT: Result := Length(ARecord.Value) <= 255; // Most providers limit TXT records
    drtSRV: Result := IsValidDomain(ARecord.Value) and
                      (ARecord.Priority >= 0) and
                      (ARecord.Weight >= 0) and
                      (ARecord.Port > 0) and (ARecord.Port < 65536);
    drtPTR: Result := IsValidDomain(ARecord.Value);
    drtCAA: Result := (ARecord.Flags >= 0) and (ARecord.Flags <= 255) and
                      (ARecord.Tag <> '') and (ARecord.Value <> '');
    else
      Result := True; // Allow other types by default
  end;
end;

end.
