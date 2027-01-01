unit DNS.Azure;

interface

uses
  System.SysUtils,
  System.Classes,
  System.JSON,
  System.Generics.Collections,
  REST.Types,
  REST.Client,
  DNS.Base;

type
  TAzureDNSProvider = class(TRecordSetDNSProvider)
  private
    FSubscriptionId: string;
    FResourceGroup: string;
    FClientId: string;

    FAccessToken: string;
    FTokenExpires: TDateTime;

    FCondition, FConditionValue: string;      // a header for the next request

    function BasePath: string;
    class function RelativeName(const AFullName, AZone: string): string; static;
    function ParseSet(AJson: TJSONObject; const AZone: string): TDNSRecordSet;
    function SetToJSON(const ASet: TDNSRecordSet): TJSONObject;

  protected
    function GetAccessToken: string; virtual;
    procedure SetAuthHeaders; override;

    function ParseZone(AJson: TJSONObject): TDNSZone; override;

    function LoadSets(const AZone: TDNSZone; const AName, AType: string): TArray<TDNSRecordSet>; override;
    procedure ApplyChange(const AZone: TDNSZone; const ARemove, AAdd: TArray<TDNSRecordSet>); override;
    function ShownName(const AFullName, AZone: string): string; override;

  public
    constructor Create(const ATenantId, AClientId, AClientSecret, ASubscriptionId, AResourceGroup: string); reintroduce;

    // Zones
    function ListZones: TObjectList<TDNSZone>; override;
    function GetZone(const ADomain: string): TDNSZone; override;
    function CreateZone(const ADomain: string): TDNSZone; override;
    function DeleteZone(const ADomain: string): Boolean; override;

    // Records
    function ListRecords(const ADomain: string; ARecordType: TDNSRecordType = drtA): TObjectList<TDNSRecord>; override;
  end;

implementation

uses
  System.Character, System.DateUtils, System.StrUtils;

const
  AZURE_API_VERSION = '2018-05-01';

{===============================================================
   Constructor
===============================================================}
constructor TAzureDNSProvider.Create(const ATenantId, AClientId, AClientSecret, ASubscriptionId, AResourceGroup: string);
begin
  inherited Create(ATenantId, AClientSecret);

  FClientId := AClientId;
  FSubscriptionId := ASubscriptionId;
  FResourceGroup := AResourceGroup;

  FRestClient.BaseURL := 'https://management.azure.com';
  FRestClient.ContentType := 'application/json';
end;

{===============================================================
   Authentication
===============================================================}

function TAzureDNSProvider.GetAccessToken: string;
var
  OAuthClient : TRESTClient;
  OAuthRequest: TRESTRequest;
  OAuthResp   : TRESTResponse;
  LExpiresIn  : Integer;
  LJSON       : TJSONObject;
begin
  // Cached token still valid?
  if (FAccessToken <> '') and (Now < FTokenExpires) then
    Exit(FAccessToken);

  OAuthClient  := TRESTClient.Create(nil);
  OAuthRequest := TRESTRequest.Create(nil);
  OAuthResp    := TRESTResponse.Create(nil);
  try
    OAuthClient.BaseURL := Format('https://login.microsoftonline.com/%s/oauth2/token', [FApiKey]);

    OAuthRequest.Client := OAuthClient;
    OAuthRequest.Response := OAuthResp;

    OAuthRequest.Method := rmPOST;
    OAuthRequest.AddParameter('grant_type', 'client_credentials', pkGETorPOST);
    OAuthRequest.AddParameter('client_id', FClientId, pkGETorPOST);
    OAuthRequest.AddParameter('client_secret', FApiSecret, pkGETorPOST);
    OAuthRequest.AddParameter('resource', 'https://management.azure.com/', pkGETorPOST);
    OAuthRequest.AddParameter('scope', 'https://management.azure.com/.default', pkGETorPOST);

    // Must be application/x-www-form-urlencoded
    OAuthRequest.AddParameter('Content-Type', 'application/x-www-form-urlencoded', TRESTRequestParameterKind.pkHTTPHEADER, [poDoNotEncode]);

    OAuthRequest.Execute;

    if OAuthResp.StatusCode <> 200 then
      raise Exception.CreateFmt('Azure OAuth error %d: %s',
        [OAuthResp.StatusCode, OAuthResp.Content]);

    LJSON := TJSONObject.ParseJSONValue(OAuthResp.Content) as TJSONObject;
    try
      FAccessToken := LJSON.GetValue<string>('access_token');
      LExpiresIn := LJSON.GetValue<Integer>('expires_in');

      // Refresh 2 minutes before expiry
      FTokenExpires := IncSecond(Now, LExpiresIn - 120);
    finally
      FreeAndNil(LJSON);
    end;

    Result := FAccessToken;
  finally
    FreeAndNil(OAuthResp);
    FreeAndNil(OAuthRequest);
    FreeAndNil(OAuthClient);
  end;
end;



procedure TAzureDNSProvider.SetAuthHeaders;
begin
  FRestRequest.Params.Delete('Authorization');
  FRestRequest.AddParameter('Authorization', 'Bearer ' + GetAccessToken, pkHTTPHEADER, [poDoNotEncode]);
  if FCondition <> '' then
    FRestRequest.AddParameter(FCondition, FConditionValue, pkHTTPHEADER, [poDoNotEncode]);
end;

function TAzureDNSProvider.BasePath: string;
begin
  Result :=
    '/subscriptions/' + FSubscriptionId +
    '/resourceGroups/' + FResourceGroup +
    '/providers/Microsoft.Network';
end;

{===============================================================
   Zone Parsing
===============================================================}

function TAzureDNSProvider.ParseZone(AJson: TJSONObject): TDNSZone;
var
  Props: TJSONObject;
begin
  Result := TDNSZone.Create;
  try
    Result.Domain := AJson.GetValue<string>('name');
    Result.Id := Result.Domain;

    if AJson.TryGetValue<TJSONObject>('properties', Props) then
    begin
      // nameServers array
      var AJSON2 : TJSONArray;
      if Props.TryGetValue<TJSONArray>('nameServers', AJson2) then
      begin
        for var item in AJson2 as TJSONArray do
          Result.NameServers.Add(item.Value);
      end;
    end;
  except
    FreeAndNil(Result);
    raise;
  end;
end;

{===============================================================
   Zones
===============================================================}

function TAzureDNSProvider.ListZones: TObjectList<TDNSZone>;
var
  LResponse: TJSONValue;
  LArr: TJSONArray;
  item: TJSONValue;
begin
  Result := TObjectList<TDNSZone>.Create(True);

  LResponse := ExecuteRequest(rmGET, BasePath + '/dnsZones?api-version=' + AZURE_API_VERSION);

  try
    if not (LResponse is TJSONObject) then Exit;

    if TJSONObject(LResponse).TryGetValue<TJSONArray>('value', LArr) then
      for item in LArr do
        Result.Add(ParseZone(item as TJSONObject));

  finally
    FreeAndNil(LResponse);
  end;
end;

function TAzureDNSProvider.GetZone(const ADomain: string): TDNSZone;
var
  LResponse: TJSONValue;
  LObj: TJSONObject;
begin
  CheckPathPart(ADomain, 'domain');
  LResponse := ExecuteRequest(rmGET, BasePath + '/dnsZones/' + ADomain + '?api-version=' + AZURE_API_VERSION);
  try
    if TJSONObject(LResponse).TryGetValue<TJSONObject>('value', LObj) then
      Result := ParseZone(LObj)
    else
      Result := ParseZone(LResponse as TJSONObject);
  finally
    FreeAndNil(LResponse);
  end;
end;

function TAzureDNSProvider.CreateZone(const ADomain: string): TDNSZone;
var
  LBody: TJSONObject;
  LResponse: TJSONValue;
begin
  CheckPathPart(ADomain, 'domain');
  LBody := TJSONObject.Create;
  try
    LBody.AddPair('location', 'global');

    LResponse := ExecuteRequest(rmPUT, BasePath + '/dnsZones/' + ADomain + '?api-version=' + AZURE_API_VERSION, LBody);

    try
      Result := ParseZone(LResponse as TJSONObject);
    finally
      FreeAndNil(LResponse);
    end;
  finally
    FreeAndNil(LBody);
  end;
end;

function TAzureDNSProvider.DeleteZone(const ADomain: string): Boolean;
var
  LResponse: TJSONValue;
begin
  CheckPathPart(ADomain, 'domain');
  LResponse := ExecuteRequest(rmDELETE, BasePath + '/dnsZones/' + ADomain + '?api-version=' + AZURE_API_VERSION);

  FreeAndNil(LResponse);
  Result := True;
end;

{===============================================================
   Record sets
===============================================================}

class function TAzureDNSProvider.RelativeName(const AFullName, AZone: string): string;
begin
  if SameText(AFullName, AZone) then
    Result := '@'
  else
    Result := AFullName.Substring(0, Length(AFullName) - Length(AZone) - 1);
end;

function TAzureDNSProvider.ShownName(const AFullName, AZone: string): string;
begin
  Result := RelativeName(AFullName, AZone);
end;

function TAzureDNSProvider.ParseSet(AJson: TJSONObject; const AZone: string): TDNSRecordSet;
var
  LProps, LTarget: TJSONObject;
  LItems: TJSONArray;
  LItem, LText, LMeta: TJSONValue;
  LName, LField, LWhole: string;

  // The values as in a zone file; AFields are the parts of one
  procedure Take(const AList: string; const AFields: array of string);
  var
    LPart, LValue: string;
    LItem: TJSONValue;
  begin
    if LProps.TryGetValue<TJSONArray>(AList, LItems) then
      for LItem in LItems do
      begin
        LValue := '';
        for LPart in AFields do
          LValue := LValue + ' ' + LItem.GetValue<string>(LPart);
        Result.Values := Result.Values + [LValue.Substring(1)];
      end;
  end;

begin
  Result := Default(TDNSRecordSet);
  LName := AJson.GetValue<string>('name');
  Result.Name := FullName(LName, AZone);
  Result.TypeName := AJson.GetValue<string>('type');
  Result.TypeName := Result.TypeName.Substring(Result.TypeName.LastIndexOf('/') + 1).ToUpper;
  AJson.TryGetValue<string>('etag', Result.Version);

  LProps := AJson.GetValue<TJSONObject>('properties');
  LProps.TryGetValue<Integer>('TTL', Result.TTL);
  if LProps.TryGetValue<TJSONValue>('metadata', LMeta) and (LMeta is TJSONObject) then
    Result.Extra := LMeta.ToJSON;            // a PUT without it would remove it
  for LField in TArray<string>.Create('targetResource', 'trafficManagementProfile') do
    if LProps.TryGetValue<TJSONObject>(LField, LTarget) and LTarget.TryGetValue<string>('id', LWhole) and (LWhole <> '') then
      Result.Locked := True;

  Take('ARecords', ['ipv4Address']);
  Take('AAAARecords', ['ipv6Address']);
  Take('MXRecords', ['preference', 'exchange']);
  Take('NSRecords', ['nsdname']);
  Take('PTRRecords', ['ptrdname']);
  Take('SRVRecords', ['priority', 'weight', 'port', 'target']);
  Take('CAARecords', ['flags', 'tag', 'value']);
  if LProps.TryGetValue<TJSONArray>('TXTRecords', LItems) then
    for LItem in LItems do
    begin
      LWhole := '';
      for LText in LItem.GetValue<TJSONArray>('value') do
        LWhole := LWhole + LText.Value;
      Result.Values := Result.Values + [QuoteText(LWhole)];
    end;
  if LProps.TryGetValue<TJSONObject>('CNAMERecord', LTarget) or LProps.TryGetValue<TJSONObject>('cnameRecord', LTarget) then
    Result.Values := [LTarget.GetValue<string>('cname')];
  if LProps.TryGetValue<TJSONObject>('SOARecord', LTarget) then
    Result.Values := [LTarget.GetValue<string>('host') + ' ' + LTarget.GetValue<string>('email')];
end;

function TAzureDNSProvider.SetToJSON(const ASet: TDNSRecordSet): TJSONObject;
var
  LProps, LItem: TJSONObject;
  LList, LTexts: TJSONArray;
  LRecord: TDNSRecord;
  LValue, LRest, LPiece: string;
begin
  if not MatchText(ASet.TypeName, ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'SRV', 'TXT', 'CAA']) then
    raise EDNSException.CreateFmt('A record of type %s cannot be changed at Azure here', [ASet.TypeName]);

  Result := TJSONObject.Create;
  LRecord := TDNSRecord.Create;
  try
    LProps := TJSONObject.Create;
    Result.AddPair('properties', LProps);
    LProps.AddPair('TTL', TJSONNumber.Create(ASet.TTL));
    if ASet.Extra <> '' then
      LProps.AddPair('metadata', TJSONObject.ParseJSONValue(ASet.Extra));

    LRecord.RecordType := ParseRecordType(ASet.TypeName);
    LList := nil;
    if LRecord.RecordType <> drtCNAME then
    begin
      LList := TJSONArray.Create;
      LProps.AddPair(ASet.TypeName.ToUpper + 'Records', LList);
    end;

    for LValue in ASet.Values do
    begin
      FromZoneValue(LValue, LRecord);
      LItem := TJSONObject.Create;
      if LList <> nil then
        LList.AddElement(LItem)
      else
        LProps.AddPair('CNAMERecord', LItem);
      case LRecord.RecordType of
        drtA: LItem.AddPair('ipv4Address', LRecord.Value);
        drtAAAA: LItem.AddPair('ipv6Address', LRecord.Value);
        drtCNAME: LItem.AddPair('cname', LRecord.Value);
        drtNS: LItem.AddPair('nsdname', LRecord.Value);
        drtPTR: LItem.AddPair('ptrdname', LRecord.Value);
        drtMX:
          begin
            LItem.AddPair('preference', TJSONNumber.Create(LRecord.Priority));
            LItem.AddPair('exchange', LRecord.Value);
          end;
        drtSRV:
          begin
            LItem.AddPair('priority', TJSONNumber.Create(LRecord.Priority));
            LItem.AddPair('weight', TJSONNumber.Create(LRecord.Weight));
            LItem.AddPair('port', TJSONNumber.Create(LRecord.Port));
            LItem.AddPair('target', LRecord.Value);
          end;
        drtCAA:
          begin
            LItem.AddPair('flags', TJSONNumber.Create(LRecord.Flags));
            LItem.AddPair('tag', LRecord.Tag);
            LItem.AddPair('value', LRecord.Value);
          end;
        drtTXT:
          begin
            // Strings of at most 255 bytes, without the quotes of a zone file
            LTexts := TJSONArray.Create;
            LItem.AddPair('value', LTexts);
            LRest := UnquoteText(LValue);
            LPiece := '';
            for var C in LRest do
            begin
              if (TEncoding.UTF8.GetByteCount(LPiece + C) > 255) and not C.IsLowSurrogate then
              begin
                LTexts.Add(LPiece);
                LPiece := '';
              end;
              LPiece := LPiece + C;
            end;
            LTexts.Add(LPiece);
          end;
      end;
    end;
    FreeAndNil(LRecord);
  except
    FreeAndNil(LRecord);
    FreeAndNil(Result);
    raise;
  end;
end;

function TAzureDNSProvider.LoadSets(const AZone: TDNSZone; const AName, AType: string): TArray<TDNSRecordSet>;
var
  LResponse: TJSONValue;
  LItems: TJSONArray;
  LItem: TJSONValue;
  LPath, LNext: string;
  LSet: TDNSRecordSet;
  LOne: Boolean;
begin
  Result := nil;
  LOne := (AName <> '') and (AType <> '');
  LPath := BasePath + '/dnsZones/' + AZone.Domain + '/' + IfThen(AType <> '', AType, 'recordsets');
  if LOne then
  begin
    CheckPathPart(RelativeName(AName, AZone.Domain), 'record name');
    LPath := LPath + '/' + RelativeName(AName, AZone.Domain);
  end;
  LPath := LPath + '?api-version=' + AZURE_API_VERSION;

  repeat
    LNext := '';
    try
      LResponse := ExecuteRequest(rmGET, LPath);
    except
      on EDNSRecordNotFound do
        if LOne then
          Exit(nil)
        else
          raise;
    end;
    try
      if not (LResponse is TJSONObject) then
        raise EDNSAPIException.Create('Azure gave no answer to the list of records');
      if LOne then
        Exit(TArray<TDNSRecordSet>.Create(ParseSet(TJSONObject(LResponse), AZone.Domain)));

      if LResponse.TryGetValue<TJSONArray>('value', LItems) then
        for LItem in LItems do
        begin
          LSet := ParseSet(LItem as TJSONObject, AZone.Domain);
          if (AName = '') or SameText(LSet.Name, AName) then
            Result := Result + [LSet];
        end;

      if LResponse.TryGetValue<string>('nextLink', LNext) and (LNext <> '') then
      begin
        // It is a whole address. The access token goes to Azure only.
        if not LNext.StartsWith(FRestClient.BaseURL + '/', True) then
          raise EDNSAPIException.Create('Azure gave an address elsewhere for the rest of the list');
        LPath := LNext.Substring(Length(FRestClient.BaseURL));
      end;
    finally
      FreeAndNil(LResponse);
    end;
  until LNext = '';
end;

// Azure has no change of several sets at once. What is new goes in first, so a failure on the
// way leaves too much and never too little. The conditions make it fail when someone else
// changed the set in between.
procedure TAzureDNSProvider.ApplyChange(const AZone: TDNSZone; const ARemove, AAdd: TArray<TDNSRecordSet>);

  function Path(const ASet: TDNSRecordSet): string;
  var
    LName: string;
  begin
    LName := RelativeName(ASet.Name, AZone.Domain);
    CheckPathPart(LName, 'record name');
    Result := BasePath + '/dnsZones/' + AZone.Domain + '/' + ASet.TypeName + '/' + LName + '?api-version=' + AZURE_API_VERSION;
  end;

  function Position(const ASet: TDNSRecordSet; const AList: TArray<TDNSRecordSet>): Integer;
  var
    I: Integer;
  begin
    for I := 0 to High(AList) do
      if AList[I].IsSame(ASet) then
        Exit(I);
    Result := -1;
  end;

  procedure Send(const ASet: TDNSRecordSet; AMethod: TRESTRequestMethod; const ACondition, AValue: string);
  var
    LBody: TJSONObject;
  begin
    LBody := nil;
    if AValue <> '' then
    begin
      FCondition := ACondition;
      FConditionValue := AValue;
    end;
    try
      if AMethod = rmPUT then
        LBody := SetToJSON(ASet);
      ExecuteRequest(AMethod, Path(ASet), LBody).Free;
    finally
      FCondition := '';
      FreeAndNil(LBody);
    end;
  end;

var
  LSet: TDNSRecordSet;
  LOld: Integer;
begin
  for LSet in AAdd do
  begin
    LOld := Position(LSet, ARemove);
    if LOld < 0 then
      Send(LSet, rmPUT, 'If-None-Match', '*')
    else
      Send(LSet, rmPUT, 'If-Match', ARemove[LOld].Version);
  end;
  for LSet in ARemove do
    if Position(LSet, AAdd) < 0 then
      Send(LSet, rmDELETE, 'If-Match', LSet.Version);
end;

{===============================================================
   Records
===============================================================}

// Unlike with the other providers, drtA is only the A records here
function TAzureDNSProvider.ListRecords(const ADomain: string; ARecordType: TDNSRecordType): TObjectList<TDNSRecord>;
begin
  Result := ListSets(ADomain, GetRecordTypeString(ARecordType));
end;

end.
