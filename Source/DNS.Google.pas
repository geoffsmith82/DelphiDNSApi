unit DNS.Google;

interface

uses
  System.JSON,
  System.Generics.Collections,
  System.SysUtils,
  System.Classes,
  REST.Types,
  DNS.Base;

type
  TGoogleDNSProvider = class(TRecordSetDNSProvider)
  private
    FProjectId: string;
  protected
    procedure SetAuthHeaders; override;
    function ParseZone(AJson: TJSONObject): TDNSZone; override;

    function LoadSets(const AZone: TDNSZone; const AName, AType: string): TArray<TDNSRecordSet>; override;
    procedure ApplyChange(const AZone: TDNSZone; const ARemove, AAdd: TArray<TDNSRecordSet>); override;
  public
    constructor Create(const AProjectId, AAccessToken: string); reintroduce;

    // Zone (ManagedZone in Google terms) operations
    function ListZones: TObjectList<TDNSZone>; override;
    function GetZone(const ADomain: string): TDNSZone; override;
    function CreateZone(const ADomain: string): TDNSZone; override;
    function DeleteZone(const ADomain: string): Boolean; override;

    property ProjectId: string read FProjectId;
  end;

implementation

uses
  System.DateUtils, System.NetEncoding;

{ TGoogleDNSProvider }

constructor TGoogleDNSProvider.Create(const AProjectId, AAccessToken: string);
begin
  inherited Create(AAccessToken); // Access token used as API key (OAuth2 Bearer)
  FProjectId := AProjectId;
  FRestClient.BaseURL := 'https://dns.googleapis.com/dns/v1';
end;

procedure TGoogleDNSProvider.SetAuthHeaders;
begin
  FRestRequest.Params.Delete('Authorization');        // and nothing else: the body is among the parameters
  FRestRequest.AddParameter('Authorization', 'Bearer ' + FApiKey, TRESTRequestParameterKind.pkHTTPHEADER, [poDoNotEncode]);
end;

function TGoogleDNSProvider.ParseZone(AJson: TJSONObject): TDNSZone;
var
  LName, LCreated: string;
  LDNSName: string;
  LNSArray: TJSONArray;
  I: Integer;
begin
  Result := TDNSZone.Create;
  try
    if AJson.TryGetValue<string>('name', LName) then
      Result.Id := LName;

    if AJson.TryGetValue<string>('dnsName', LDNSName) then
    begin
      Result.Domain := LDNSName;
      if Result.Domain.EndsWith('.') then
        Result.Domain := Result.Domain.Remove(Length(Result.Domain) - 1);
    end;

    if AJson.TryGetValue<string>('creationTime', LCreated) then
      Result.CreatedAt := ISO8601ToDate(LCreated);

    // Name servers
    if AJson.TryGetValue<TJSONArray>('nameServers', LNSArray) then
      for I := 0 to LNSArray.Count - 1 do
        Result.NameServers.Add(LNSArray.Items[I].Value);
  except
    FreeandNil(Result);
    raise;
  end;
end;

function TGoogleDNSProvider.ListZones: TObjectList<TDNSZone>;
var
  LResponse: TJSONValue;
  LZones: TJSONArray;
  LZoneObj: TJSONObject;
  LNextPageToken: string;
begin
  Result := TObjectList<TDNSZone>.Create(True);
  LNextPageToken := '';

  repeat
    if LNextPageToken <> '' then
      LResponse := ExecuteRequest(rmGET, Format('/projects/%s/managedZones?pageToken=%s', [FProjectId, LNextPageToken]))
    else
      LResponse := ExecuteRequest(rmGET, '/projects/' + FProjectId + '/managedZones');

    try
      if Assigned(LResponse) and (LResponse is TJSONObject) then
      begin
        // It is left out when there are none
        if TJSONObject(LResponse).TryGetValue<TJSONArray>('managedZones', LZones) then
        begin
          for var i := 0 to LZones.Count - 1 do
          begin
            LZoneObj := LZones[i] as TJSONObject;
            if LZoneObj is TJSONObject then
              Result.Add(ParseZone(LZoneObj));
          end;
        end;

        LNextPageToken := '';
        TJSONObject(LResponse).TryGetValue<string>('nextPageToken', LNextPageToken);
      end;
    finally
      FreeandNil(LResponse);
    end;
  until LNextPageToken = '';
end;

function TGoogleDNSProvider.GetZone(const ADomain: string): TDNSZone;
var
  LZones: TObjectList<TDNSZone>;
  LZone: TDNSZone;
begin
  LZones := ListZones;
  try
    for var i := 0 to LZones.Count - 1 do
    begin
      LZone := LZones[i];
      if SameText(LZone.Domain, ADomain) or SameText(LZone.Domain, ADomain + '.') then
      begin
        Result := LZone.Clone;
        Exit;
      end;
    end;
  finally
    FreeandNil(LZones);
  end;

  raise EDNSZoneNotFound.Create('Zone not found: ' + ADomain);
end;

function TGoogleDNSProvider.CreateZone(const ADomain: string): TDNSZone;
var
  LPayload: TJSONObject;
  LResponse: TJSONObject;
  LDnsName: string;
begin
  LPayload := TJSONObject.Create;
  try
    // Ensure dnsName always ends with a dot (Google requires it)
    if ADomain.EndsWith('.') then
      LDnsName := ADomain
    else
      LDnsName := ADomain + '.';

    LPayload.AddPair('name', TJSONString.Create(ADomain.Replace('.', '-')));
    LPayload.AddPair('dnsName', TJSONString.Create(LDnsName));
    LPayload.AddPair('description', 'Managed by Delphi DNS library');

    LResponse := ExecuteRequest(rmPOST, '/projects/' + FProjectId + '/managedZones', LPayload) as TJSONObject;
    try
      Result := ParseZone(LResponse);
    finally
      FreeandNil(LResponse);
    end;
  finally
    FreeandNil(LPayload);
  end;
end;

function TGoogleDNSProvider.DeleteZone(const ADomain: string): Boolean;
var
  LZone: TDNSZone;
begin
  LZone := GetZone(ADomain);
  try
    ExecuteRequest(rmDELETE, '/projects/' + FProjectId + '/managedZones/' + LZone.Id).Free;
    Result := True;
  finally
    FreeandNil(LZone);
  end;
end;

function TGoogleDNSProvider.LoadSets(const AZone: TDNSZone; const AName, AType: string): TArray<TDNSRecordSet>;
var
  LResponse: TJSONValue;
  LItems, LValues: TJSONArray;
  LItem, LValue, LOther: TJSONValue;
  LSet: TDNSRecordSet;
  LPath, LQuery, LToken: string;
begin
  Result := nil;
  LPath := Format('/projects/%s/managedZones/%s/rrsets?maxResults=1000', [FProjectId, AZone.Id]);
  if AName <> '' then
  begin
    LPath := LPath + '&name=' + AName + '.';
    if AType <> '' then
      LPath := LPath + '&type=' + AType;       // only together with a name
  end;

  LQuery := '';
  repeat
    LToken := '';
    LResponse := ExecuteRequest(rmGET, LPath + LQuery);
    try
      if not (LResponse is TJSONObject) then
        raise EDNSAPIException.Create('Google gave no answer to the list of records');

      if LResponse.TryGetValue<TJSONArray>('rrsets', LItems) then
        for LItem in LItems do
        begin
          LSet := Default(TDNSRecordSet);
          LSet.Name := LItem.GetValue<string>('name').TrimRight(['.']);
          LSet.TypeName := LItem.GetValue<string>('type');
          LItem.TryGetValue<Integer>('ttl', LSet.TTL);
          LSet.Locked := LItem.TryGetValue<TJSONValue>('routingPolicy', LOther);
          if LItem.TryGetValue<TJSONArray>('rrdatas', LValues) then
            for LValue in LValues do
              LSet.Values := LSet.Values + [LValue.Value];
          if (AType = '') or SameText(LSet.TypeName, AType) then
            Result := Result + [LSet];
        end;

      LResponse.TryGetValue<string>('nextPageToken', LToken);
    finally
      FreeAndNil(LResponse);
    end;
    LQuery := '&pageToken=' + TNetEncoding.URL.Encode(LToken);
  until LToken = '';
end;

// One change, which Google does as a whole or not at all. What is deleted must be exactly as it
// is there, so the change fails when someone else changed it in between.
procedure TGoogleDNSProvider.ApplyChange(const AZone: TDNSZone; const ARemove, AAdd: TArray<TDNSRecordSet>);
var
  LChange: TJSONObject;

  procedure Add(const AField: string; const ASets: TArray<TDNSRecordSet>);
  var
    LList, LValues: TJSONArray;
    LItem: TJSONObject;
    LSet: TDNSRecordSet;
    LValue: string;
  begin
    if ASets = nil then
      Exit;
    LList := TJSONArray.Create;
    LChange.AddPair(AField, LList);
    for LSet in ASets do
    begin
      LItem := TJSONObject.Create;
      LList.AddElement(LItem);
      LItem.AddPair('name', LSet.Name + '.');
      LItem.AddPair('type', LSet.TypeName);
      LItem.AddPair('ttl', TJSONNumber.Create(LSet.TTL));
      LValues := TJSONArray.Create;
      LItem.AddPair('rrdatas', LValues);
      for LValue in LSet.Values do
        LValues.Add(LValue);
    end;
  end;

begin
  LChange := TJSONObject.Create;
  try
    Add('deletions', ARemove);
    Add('additions', AAdd);
    ExecuteRequest(rmPOST, Format('/projects/%s/managedZones/%s/changes', [FProjectId, AZone.Id]), LChange).Free;
  finally
    FreeAndNil(LChange);
  end;
end;

end.
